package io.sessionlayer.controlplane.ca;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import io.sessionlayer.controlplane.ca.backend.aws.AwsKmsProperties;
import io.sessionlayer.controlplane.ca.backend.azure.AzureKeyVaultProperties;
import io.sessionlayer.controlplane.ca.backend.vault.VaultSshProperties;
import io.sessionlayer.controlplane.mtls.MtlsProperties;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;

class SigningDeadlineTest {

	private static final Duration BUDGET = Duration.ofSeconds(8);

	@SuppressWarnings("unchecked")
	private static <T> ObjectProvider<T> provider(T value) {
		ObjectProvider<T> provider = mock(ObjectProvider.class);
		when(provider.getIfAvailable()).thenReturn(value);
		return provider;
	}

	private static MtlsProperties rpcTimeout(Duration timeout) {
		MtlsProperties mtls = new MtlsProperties();
		mtls.setRpcTimeout(timeout);
		return mtls;
	}

	private static SigningDeadline deadline(Duration budget, AzureKeyVaultProperties azure, AwsKmsProperties aws,
			VaultSshProperties vault) {
		return new SigningDeadline(budget, rpcTimeout(Duration.ofSeconds(15)), provider(azure), provider(aws),
				provider(vault));
	}

	private static AzureKeyVaultProperties azure(Duration timeout) {
		AzureKeyVaultProperties properties = new AzureKeyVaultProperties();
		properties.setEnabled(true);
		properties.setTimeout(timeout);
		return properties;
	}

	private static AwsKmsProperties aws(Duration timeout) {
		AwsKmsProperties properties = new AwsKmsProperties();
		properties.setEnabled(true);
		properties.setTimeout(timeout);
		return properties;
	}

	private static VaultSshProperties vault(Duration timeout) {
		VaultSshProperties properties = new VaultSshProperties();
		properties.setEnabled(true);
		properties.setTimeout(timeout);
		return properties;
	}

	/**
	 * The shipped defaults fit: every backend enabled, every timeout at its
	 * default.
	 */
	@Test
	void theDefaultsFitTheDefaultBudget() {
		AzureKeyVaultProperties azure = new AzureKeyVaultProperties();
		azure.setEnabled(true);
		AwsKmsProperties aws = new AwsKmsProperties();
		aws.setEnabled(true);
		VaultSshProperties vault = new VaultSshProperties();
		vault.setEnabled(true);

		assertThat(deadline(BUDGET, azure, aws, vault).budget()).isEqualTo(BUDGET);
	}

	@Test
	void aBudgetThatIsNotShorterThanTheRpcTimeoutIsRefused() {
		for (Duration budget : List.of(Duration.ofSeconds(15), Duration.ofSeconds(16))) {
			assertThatThrownBy(() -> new SigningDeadline(budget, rpcTimeout(Duration.ofSeconds(15)), provider(null),
					provider(null), provider(null))).isInstanceOf(IllegalStateException.class)
					.hasMessageContaining("sessionlayer.ca.sign-timeout").hasMessageContaining("rpc-timeout");
		}
		assertThat(new SigningDeadline(Duration.ofMillis(14_999), rpcTimeout(Duration.ofSeconds(15)), provider(null),
				provider(null), provider(null)).budget()).isEqualTo(Duration.ofMillis(14_999));
	}

	@Test
	void aBudgetThatIsNotPositiveIsRefused() {
		for (Duration budget : List.of(Duration.ZERO, Duration.ofSeconds(-1))) {
			assertThatThrownBy(() -> deadline(budget, null, null, null)).isInstanceOf(IllegalStateException.class)
					.hasMessageContaining("positive");
		}
	}

	/**
	 * Key Vault: two attempts of the timeout and a 200 ms pause. 3.9 s fits 8 s (8
	 * s exactly); 4 s does not.
	 */
	@Test
	void anAzureTimeoutWhoseRetriesOutliveTheBudgetIsRefused() {
		assertThat(deadline(BUDGET, azure(Duration.ofMillis(3_900)), null, null).budget()).isEqualTo(BUDGET);
		assertThatThrownBy(() -> deadline(BUDGET, azure(Duration.ofSeconds(4)), null, null))
				.isInstanceOf(IllegalStateException.class).hasMessageContaining("sessionlayer.ca.azure.timeout")
				.hasMessageContaining("PT8.2S").hasMessageContaining("sessionlayer.ca.sign-timeout");
	}

	@Test
	void anAwsTimeoutWhoseRetriesOutliveTheBudgetIsRefused() {
		assertThat(deadline(BUDGET, null, aws(Duration.ofMillis(3_900)), null).budget()).isEqualTo(BUDGET);
		assertThatThrownBy(() -> deadline(BUDGET, null, aws(Duration.ofSeconds(4)), null))
				.isInstanceOf(IllegalStateException.class).hasMessageContaining("sessionlayer.ca.aws.timeout")
				.hasMessageContaining("PT8.2S");
	}

	/** Vault: an AppRole login and a sign, each up to the timeout. */
	@Test
	void aVaultTimeoutWhoseLoginAndSignOutliveTheBudgetIsRefused() {
		assertThat(deadline(BUDGET, null, null, vault(Duration.ofSeconds(4))).budget()).isEqualTo(BUDGET);
		assertThatThrownBy(() -> deadline(BUDGET, null, null, vault(Duration.ofMillis(4_001))))
				.isInstanceOf(IllegalStateException.class).hasMessageContaining("sessionlayer.ca.vault.timeout");
	}

	@Test
	void aDisabledBackendsTimeoutIsNotChecked() {
		AzureKeyVaultProperties azure = azure(Duration.ofMinutes(1));
		azure.setEnabled(false);
		AwsKmsProperties aws = aws(Duration.ofMinutes(1));
		aws.setEnabled(false);
		VaultSshProperties vault = vault(Duration.ofMinutes(1));
		vault.setEnabled(false);

		assertThat(deadline(BUDGET, azure, aws, vault).budget()).isEqualTo(BUDGET);
	}

	@Test
	void aSignatureWithinTheBudgetReturnsItsResultAndAFailureIsRethrownAsIs() {
		SigningDeadline deadline = new SigningDeadline(BUDGET);
		IllegalArgumentException refused = new IllegalArgumentException("refused");

		assertThat(deadline.call(() -> "signed")).isEqualTo("signed");
		assertThat(catchThrowable(() -> deadline.call(() -> {
			throw refused;
		}))).isSameAs(refused);
	}

	/**
	 * A key service that accepts the connection and never answers: the caller is
	 * released at the budget with a retryable failure, and the abandoned read is
	 * ended by the interrupt closing its socket rather than left to the client's
	 * own timeouts. ({@code GrpcErrorsSigningFailureTest} shows the failure reaches
	 * a Gateway as UNAVAILABLE.)
	 */
	@Test
	void aSignatureBlockedOnASilentSocketIsReleasedAtTheBudgetAndItsSocketClosed() throws Exception {
		SigningDeadline deadline = new SigningDeadline(Duration.ofMillis(500));
		List<Socket> accepted = new ArrayList<>();
		try (ServerSocket silent = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
			Thread.ofVirtual().start(() -> {
				try {
					accepted.add(silent.accept());
				} catch (Exception ignored) {
					// closed at the end of the test
				}
			});
			CompletableFuture<Throwable> readEnded = new CompletableFuture<>();

			long started = System.nanoTime();
			Throwable thrown = catchThrowable(() -> deadline.call(() -> {
				try (Socket socket = new Socket(InetAddress.getLoopbackAddress(), silent.getLocalPort());
						InputStream in = socket.getInputStream()) {
					return in.read();
				} catch (Exception e) {
					readEnded.complete(e);
					throw e;
				}
			}));
			Duration took = Duration.ofNanos(System.nanoTime() - started);

			assertThat(took).isGreaterThanOrEqualTo(Duration.ofMillis(500)).isLessThan(Duration.ofSeconds(3));
			assertThat(thrown).isInstanceOf(SigningDeadline.SignatureTimedOut.class)
					.hasMessageContaining("sessionlayer.ca.sign-timeout");
			assertThat(((SigningDeadline.SignatureTimedOut) thrown).retryable()).isTrue();
			assertThat(readEnded.get(5, TimeUnit.SECONDS)).isInstanceOf(SocketException.class);
		} finally {
			for (Socket socket : accepted) {
				socket.close();
			}
		}
	}
}
