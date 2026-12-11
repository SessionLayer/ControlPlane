package io.sessionlayer.controlplane.data;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import io.sessionlayer.controlplane.ca.mtls.InternalMtlsCaFactory;
import io.sessionlayer.controlplane.ca.mtls.InternalMtlsCaService;
import io.sessionlayer.controlplane.data.config.CaConfigRepository;
import io.sessionlayer.controlplane.data.runtime.CaKeyMaterial;
import io.sessionlayer.controlplane.data.runtime.CaKeyMaterialRepository;
import java.security.cert.X509Certificate;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;

/**
 * The guards that keep a signer for every kind, on a real Postgres, as the
 * schema owner, the one role that can delete key material: the key of a kind's
 * active CA cannot be deleted, nor either table truncated, and a CA without its
 * key cannot be promoted to active, while the key of an incoming, outgoing,
 * expired or deleted CA stays deletable. The disaster-recovery rebuild of the
 * internal mTLS CA, which retires the CA, then deletes its key, then its row,
 * in one transaction, still goes through.
 */
class CaKeyMaterialKeepActiveIT extends AbstractDataIT {

	private static final Duration WAIT = Duration.ofSeconds(20);

	private static final String RETIRE_MTLS = "UPDATE config.ca_config SET rotation_state = 'expired'"
			+ " WHERE ca_kind = 'mtls'";
	private static final String DELETE_MTLS_KEY = "DELETE FROM runtime.ca_key_material"
			+ " WHERE ca_config_id IN (SELECT id FROM config.ca_config WHERE ca_kind = 'mtls')";
	private static final String DELETE_MTLS_ROW = "DELETE FROM config.ca_config WHERE ca_kind = 'mtls'";
	private static final String DELETE_KEY_OF = "DELETE FROM runtime.ca_key_material WHERE ca_config_id = ?";
	private static final String SET_STATE = "UPDATE config.ca_config SET rotation_state = ? WHERE id = ?";

	private static final String ACTIVE_KEY_REFUSED = "the key material of the active mtls CA cannot be deleted:"
			+ " a kind must keep a signer";
	private static final String NO_KEY_REFUSED = "has no key material, so it cannot become active";

	private static final String RESTRICT_VIOLATION = "23001";
	private static final String FOREIGN_KEY_VIOLATION = "23503";

	@Autowired
	private InternalMtlsCaService mtls;
	@Autowired
	private InternalMtlsCaFactory factory;
	@Autowired
	private CaConfigRepository caConfigs;
	@Autowired
	private CaKeyMaterialRepository caKeyMaterials;

	/** Every test starts from one active mtls CA, as a first start leaves it. */
	@BeforeEach
	void oneActiveMtlsCa() throws SQLException {
		try (Connection owner = owner()) {
			owner.setAutoCommit(false);
			rebuild(owner);
			owner.commit();
		}
		mtls.loadOrProvision("local").block(WAIT);
	}

	/** DW-006: the statement the rebuild used to run on its own. */
	@Test
	void theActiveCasKeyCannotBeDeletedEvenByTheOwner() throws SQLException {
		X509Certificate before = mtls.activeBackend().block(WAIT).caCertificate();

		try (Connection owner = owner(); Statement sql = owner.createStatement()) {
			Throwable refused = catchThrowable(() -> sql.executeUpdate(DELETE_MTLS_KEY));
			assertRefused(refused, RESTRICT_VIOLATION, ACTIVE_KEY_REFUSED);
		}

		assertThat(mtls.activeBackend().block(WAIT).caCertificate()).isEqualTo(before);
	}

	/** A TRUNCATE fires no row trigger, so it is refused outright. */
	@Test
	void theKeyTableCannotBeTruncatedEvenByTheOwner() throws SQLException {
		X509Certificate before = mtls.activeBackend().block(WAIT).caCertificate();

		Throwable refused = truncateAndRollBack("runtime.ca_key_material");

		assertRefused(refused, RESTRICT_VIOLATION, "runtime.ca_key_material cannot be truncated");
		assertThat(mtls.activeBackend().block(WAIT).caCertificate()).isEqualTo(before);
	}

	@ParameterizedTest
	@ValueSource(strings = {"incoming", "outgoing", "expired"})
	void theKeyOfACaThatIsNotActiveStaysDeletable(String state) throws SQLException {
		UUID ca = saveMtlsCa(state);

		assertThat(deleteKeyOf(ca)).isEqualTo(1);
		assertThat(caKeyMaterials.findByCaConfigId(ca).block(WAIT)).isNull();
	}

	/** A CA deleted over the API leaves its key behind; the owner can remove it. */
	@Test
	void theKeyOfADeletedCaStaysDeletable() throws SQLException {
		UUID ca = saveMtlsCa("expired");
		caConfigs.deleteById(ca).block(WAIT);

		assertThat(deleteKeyOf(ca)).isEqualTo(1);
	}

	/**
	 * The rebuild in operations/disaster-recovery.md: one transaction retires the
	 * CA, then deletes its key, then its row. The next start provisions a new CA.
	 */
	@Test
	void theRebuildRetiresTheCaThenDeletesItsKeyThenItsRow() throws SQLException {
		UUID old = caConfigs.findByCaKindAndRotationState("mtls", "active").block(WAIT).id();
		X509Certificate before = mtls.activeBackend().block(WAIT).caCertificate();

		List<Integer> counts;
		try (Connection owner = owner()) {
			owner.setAutoCommit(false);
			counts = rebuild(owner);
			owner.commit();
		}

		assertThat(counts).as("UPDATE 1, DELETE 1, DELETE 1").containsExactly(1, 1, 1);
		assertThat(caConfigs.findByCaKind("mtls").collectList().block(WAIT)).isEmpty();
		assertThat(caKeyMaterials.findByCaConfigId(old).block(WAIT)).isNull();
		X509Certificate rebuilt = mtls.loadOrProvision("local").block(WAIT).caCertificate();
		assertThat(rebuilt.getPublicKey().getEncoded()).isNotEqualTo(before.getPublicKey().getEncoded());
	}

	/**
	 * A delete racing the promotion of the CA whose key it deletes waits for the
	 * promotion to commit and is then refused. Read without a lock, the row would
	 * still be incoming, and the newly active CA would be left without its key.
	 */
	@Test
	void aDeleteRacingThePromotionOfItsCaWaitsForItAndIsRefused() throws Exception {
		UUID active = caConfigs.findByCaKindAndRotationState("mtls", "active").block(WAIT).id();
		UUID incoming = saveMtlsCa("incoming");

		// Closed in reverse: the promotion rolls back before the deleter is closed.
		try (ExecutorService deletes = Executors.newSingleThreadExecutor();
				Connection deleting = owner();
				Connection promoting = owner()) {
			promoting.setAutoCommit(false);
			setState(promoting, active, "outgoing");
			setState(promoting, incoming, "active");
			try (Statement sql = deleting.createStatement()) {
				sql.execute("SET lock_timeout = '30s'");
			}
			// Read before the delete starts: it holds its connection until it returns.
			int deleter = backendPid(deleting);
			int promoter = backendPid(promoting);

			Future<Integer> delete = deletes.submit(() -> deleteKeyOf(deleting, incoming));
			awaitBlocked(deleter, promoter, delete);
			promoting.commit();

			Throwable outcome = catchThrowable(() -> delete.get(WAIT.toSeconds(), TimeUnit.SECONDS));
			assertThat(outcome).isInstanceOf(ExecutionException.class);
			assertRefused(outcome.getCause(), RESTRICT_VIOLATION, ACTIVE_KEY_REFUSED);
		}

		CaKeyMaterial kept = caKeyMaterials.findByCaConfigId(incoming).block(WAIT);
		assertThat(kept).as("the promoted CA keeps its key").isNotNull();
		X509Certificate promoted = mtls.activeBackend().block(WAIT).caCertificate();
		assertThat(promoted.getPublicKey().getEncoded()).isEqualTo(kept.publicKey());
	}

	/** The rows a TRUNCATE would remove include every kind's active CA. */
	@Test
	void theCaConfigTableCannotBeTruncatedEvenByTheOwner() throws SQLException {
		X509Certificate before = mtls.activeBackend().block(WAIT).caCertificate();

		Throwable refused = truncateAndRollBack("config.ca_config");

		assertRefused(refused, RESTRICT_VIOLATION, "config.ca_config cannot be truncated");
		assertThat(mtls.activeBackend().block(WAIT).caCertificate()).isEqualTo(before);
	}

	/** A rotation's incoming CA whose key was deleted is not promoted. */
	@Test
	void anIncomingCaWithoutItsKeyCannotBePromoted() throws SQLException {
		UUID active = caConfigs.findByCaKindAndRotationState("mtls", "active").block(WAIT).id();
		X509Certificate before = mtls.activeBackend().block(WAIT).caCertificate();
		UUID incoming = saveMtlsCa("incoming");
		assertThat(deleteKeyOf(incoming)).isEqualTo(1);

		try (Connection owner = owner()) {
			owner.setAutoCommit(false);
			setState(owner, active, "outgoing");
			Throwable refused = catchThrowable(() -> setState(owner, incoming, "active"));
			owner.rollback();
			assertRefused(refused, FOREIGN_KEY_VIOLATION, NO_KEY_REFUSED);
		}

		assertThat(mtls.activeBackend().block(WAIT).caCertificate()).isEqualTo(before);
	}

	/**
	 * The other order of the race above: the delete of the incoming CA's key comes
	 * first and holds its lock on the CA's row, so the promotion waits for it and,
	 * once the delete commits, finds no key and is refused.
	 */
	@Test
	void aPromotionRacingTheDeleteOfItsKeyWaitsForItAndIsRefused() throws Exception {
		UUID active = caConfigs.findByCaKindAndRotationState("mtls", "active").block(WAIT).id();
		X509Certificate before = mtls.activeBackend().block(WAIT).caCertificate();
		UUID incoming = saveMtlsCa("incoming");

		// Closed in reverse: the delete rolls back before the promoter is closed.
		try (ExecutorService promotes = Executors.newSingleThreadExecutor();
				Connection promoting = owner();
				Connection deleting = owner()) {
			deleting.setAutoCommit(false);
			assertThat(deleteKeyOf(deleting, incoming)).isEqualTo(1);
			promoting.setAutoCommit(false);
			try (Statement sql = promoting.createStatement()) {
				sql.execute("SET lock_timeout = '30s'");
			}
			setState(promoting, active, "outgoing");
			// Read before the promotion starts: it holds its connection until it returns.
			int promoter = backendPid(promoting);
			int deleter = backendPid(deleting);

			Future<?> promotion = promotes.submit(() -> {
				setState(promoting, incoming, "active");
				return null;
			});
			awaitBlocked(promoter, deleter, promotion);
			deleting.commit();

			Throwable outcome = catchThrowable(() -> promotion.get(WAIT.toSeconds(), TimeUnit.SECONDS));
			promoting.rollback();
			assertThat(outcome).isInstanceOf(ExecutionException.class);
			assertRefused(outcome.getCause(), FOREIGN_KEY_VIOLATION, NO_KEY_REFUSED);
		}

		assertThat(mtls.activeBackend().block(WAIT).caCertificate()).isEqualTo(before);
	}

	/**
	 * The TRUNCATE's failure, or {@code null}. Rolled back either way, so a build
	 * without the guard does not empty a table other tests share.
	 */
	private static Throwable truncateAndRollBack(String table) throws SQLException {
		try (Connection owner = owner(); Statement sql = owner.createStatement()) {
			owner.setAutoCommit(false);
			Throwable refused = catchThrowable(() -> sql.execute("TRUNCATE " + table));
			owner.rollback();
			return refused;
		}
	}

	/** Retires, deletes the key, then the row; returns the three counts. */
	private static List<Integer> rebuild(Connection owner) throws SQLException {
		try (Statement sql = owner.createStatement()) {
			int retired = sql.executeUpdate(RETIRE_MTLS);
			int keys = sql.executeUpdate(DELETE_MTLS_KEY);
			int rows = sql.executeUpdate(DELETE_MTLS_ROW);
			return List.of(retired, keys, rows);
		}
	}

	private UUID saveMtlsCa(String state) {
		InternalMtlsCaFactory.Provisioned ca = factory.create("mtls-ca-" + UUID.randomUUID(), state);
		caConfigs.save(ca.config()).then(caKeyMaterials.save(ca.material())).block(WAIT);
		return ca.config().id();
	}

	private static int deleteKeyOf(UUID ca) throws SQLException {
		try (Connection owner = owner()) {
			return deleteKeyOf(owner, ca);
		}
	}

	private static int deleteKeyOf(Connection owner, UUID ca) throws SQLException {
		try (PreparedStatement delete = owner.prepareStatement(DELETE_KEY_OF)) {
			delete.setObject(1, ca);
			return delete.executeUpdate();
		}
	}

	private static void setState(Connection owner, UUID ca, String state) throws SQLException {
		try (PreparedStatement update = owner.prepareStatement(SET_STATE)) {
			update.setString(1, state);
			update.setObject(2, ca);
			assertThat(update.executeUpdate()).isEqualTo(1);
		}
	}

	/**
	 * Waits until the backend {@code waiter} is blocked by {@code holder}, and
	 * fails if its statement finishes without waiting.
	 */
	private static void awaitBlocked(int waiter, int holder, Future<?> statement) throws Exception {
		long deadline = System.nanoTime() + WAIT.toNanos();
		try (Connection observer = owner();
				PreparedStatement blocked = observer.prepareStatement("SELECT ? = ANY (pg_blocking_pids(?))")) {
			blocked.setInt(1, holder);
			blocked.setInt(2, waiter);
			while (true) {
				assertThat(statement).as("the statement waits for the uncommitted one").isNotDone();
				try (ResultSet row = blocked.executeQuery()) {
					if (row.next() && row.getBoolean(1)) {
						return;
					}
				}
				assertThat(System.nanoTime() - deadline).as("blocked within %s", WAIT).isNegative();
				Thread.sleep(50);
			}
		}
	}

	private static int backendPid(Connection connection) throws SQLException {
		try (Statement sql = connection.createStatement();
				ResultSet pid = sql.executeQuery("SELECT pg_backend_pid()")) {
			assertThat(pid.next()).isTrue();
			return pid.getInt(1);
		}
	}

	private static void assertRefused(Throwable error, String sqlState, String message) {
		assertThat(error).isInstanceOf(SQLException.class).hasMessageContaining(message);
		assertThat(((SQLException) error).getSQLState()).as("SQLSTATE").isEqualTo(sqlState);
	}

	private static Connection owner() throws SQLException {
		return DriverManager.getConnection(POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword());
	}
}
