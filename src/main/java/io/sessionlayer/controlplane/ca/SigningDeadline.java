package io.sessionlayer.controlplane.ca;

import io.sessionlayer.controlplane.ca.backend.CaSigningFailedException;
import io.sessionlayer.controlplane.ca.backend.aws.AwsKmsProperties;
import io.sessionlayer.controlplane.ca.backend.aws.AwsKmsSignerFactory;
import io.sessionlayer.controlplane.ca.backend.azure.AzureKeyVaultProperties;
import io.sessionlayer.controlplane.ca.backend.azure.AzureKeyVaultSignerFactory;
import io.sessionlayer.controlplane.ca.backend.vault.VaultSshProperties;
import io.sessionlayer.controlplane.ca.backend.vault.VaultSshSignerFactory;
import io.sessionlayer.controlplane.ca.sign.EcdsaSignatures;
import io.sessionlayer.controlplane.mtls.MtlsProperties;
import java.time.Duration;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * The wall-clock budget of one signature by a key service: Azure Key Vault, AWS
 * KMS or Vault ({@code sessionlayer.ca.sign-timeout}, 8 seconds by default).
 *
 * <p>
 * A Gateway asks for a session certificate with its own deadline
 * ({@code cp_rpc_timeout_secs}, 10 seconds by default), and the Control Plane
 * answers within {@code sessionlayer.mtls.rpc-timeout}. A signature that
 * outlives either is useless: the Gateway has given up and fails the session,
 * while the Control Plane keeps a thread waiting on the key service. So a
 * signature that has not finished within the budget fails as a retryable outage
 * ({@code UNAVAILABLE} on the gRPC plane), which a Gateway fails over and
 * retries on.
 *
 * <p>
 * Two things hold the bound. Each backend's own timeouts and retries must fit
 * inside it, checked at startup: a configuration in which the key service's
 * client could still be retrying after the budget is refused. And the call
 * itself runs on a virtual thread that is interrupted at the budget, which
 * closes its sockets, so a key service that accepts a connection and never
 * answers cannot hold the caller past the budget, whatever its client does.
 */
@Component
public class SigningDeadline implements AutoCloseable {

	private final Duration budget;
	private final ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor();

	@Autowired
	public SigningDeadline(@Value("${sessionlayer.ca.sign-timeout:PT8S}") Duration budget, MtlsProperties mtls,
			ObjectProvider<AzureKeyVaultProperties> azure, ObjectProvider<AwsKmsProperties> aws,
			ObjectProvider<VaultSshProperties> vault) {
		if (budget == null || budget.isZero() || budget.isNegative()) {
			throw new IllegalStateException("sessionlayer.ca.sign-timeout must be positive");
		}
		if (budget.compareTo(mtls.getRpcTimeout()) >= 0) {
			throw new IllegalStateException(
					"sessionlayer.ca.sign-timeout (" + budget + ") must be shorter than sessionlayer.mtls.rpc-timeout ("
							+ mtls.getRpcTimeout() + "): a signature that outlives the RPC answers no one");
		}
		AzureKeyVaultProperties azureProperties = azure.getIfAvailable();
		if (azureProperties != null && azureProperties.isEnabled()) {
			requireFits(budget, "sessionlayer.ca.azure.timeout", azureProperties.getTimeout(),
					AzureKeyVaultSignerFactory.worstCase(azureProperties.getTimeout()),
					AzureKeyVaultSignerFactory.ATTEMPTS + " attempts");
		}
		AwsKmsProperties awsProperties = aws.getIfAvailable();
		if (awsProperties != null && awsProperties.isEnabled()) {
			requireFits(budget, "sessionlayer.ca.aws.timeout", awsProperties.getTimeout(),
					AwsKmsSignerFactory.worstCase(awsProperties.getTimeout()),
					AwsKmsSignerFactory.ATTEMPTS + " attempts");
		}
		VaultSshProperties vaultProperties = vault.getIfAvailable();
		if (vaultProperties != null && vaultProperties.isEnabled()) {
			requireFits(budget, "sessionlayer.ca.vault.timeout", vaultProperties.getTimeout(),
					VaultSshSignerFactory.worstCase(vaultProperties.getTimeout()), "a login and a sign");
		}
		this.budget = budget;
	}

	/** A deadline with no configuration to check, for tests of what it bounds. */
	SigningDeadline(Duration budget) {
		this.budget = budget;
	}

	private static void requireFits(Duration budget, String property, Duration timeout, Duration worstCase,
			String calls) {
		if (worstCase.compareTo(budget) > 0) {
			throw new IllegalStateException(property + " (" + timeout + ") lets one signature take up to " + worstCase
					+ " (" + calls + "), longer than sessionlayer.ca.sign-timeout (" + budget
					+ "): lower the timeout or raise the budget");
		}
	}

	public Duration budget() {
		return budget;
	}

	/**
	 * {@code signer}, with every signature it makes held to the budget. Its public
	 * key and capabilities are local and are not.
	 */
	public SshCertSigner bound(SshCertSigner signer) {
		return new SshCertSigner() {
			@Override
			public CaKeyType keyType() {
				return signer.keyType();
			}

			@Override
			public byte[] caPublicKeyBlob() {
				return signer.caPublicKeyBlob();
			}

			@Override
			public String caAuthorizedKey(String comment) {
				return signer.caAuthorizedKey(comment);
			}

			@Override
			public SignerCapabilities capabilities() {
				return signer.capabilities();
			}

			@Override
			public OpenSshCertificate signCertificate(CertificateRequest request) {
				return call(() -> signer.signCertificate(request));
			}

			@Override
			public EcdsaSignatures.RS rawSign(byte[] toBeSigned) {
				return call(() -> signer.rawSign(toBeSigned));
			}
		};
	}

	/**
	 * Runs {@code signature} and returns its result, or rethrows what it threw.
	 * Past the budget it is interrupted and {@link SignatureTimedOut} is thrown.
	 */
	public <T> T call(Callable<T> signature) {
		Future<T> pending = executor.submit(signature);
		try {
			return pending.get(budget.toNanos(), TimeUnit.NANOSECONDS);
		} catch (TimeoutException late) {
			pending.cancel(true);
			throw new SignatureTimedOut(budget, late);
		} catch (InterruptedException interrupted) {
			pending.cancel(true);
			Thread.currentThread().interrupt();
			throw new SignatureTimedOut(budget, interrupted);
		} catch (ExecutionException failed) {
			Throwable cause = failed.getCause();
			if (cause instanceof RuntimeException runtime) {
				throw runtime;
			}
			if (cause instanceof Error error) {
				throw error;
			}
			throw new IllegalStateException("CA signing failed", cause);
		}
	}

	@Override
	public void close() {
		executor.shutdownNow();
	}

	/**
	 * The key service did not produce the signature within the budget. A transient
	 * outage: the caller fails over or retries.
	 */
	public static final class SignatureTimedOut extends CaSigningFailedException {
		public SignatureTimedOut(Duration budget, Throwable cause) {
			super("the CA did not sign within sessionlayer.ca.sign-timeout (" + budget + ")", cause, true);
		}
	}
}
