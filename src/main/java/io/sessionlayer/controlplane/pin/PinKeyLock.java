package io.sessionlayer.controlplane.pin;

import org.springframework.r2dbc.core.DatabaseClient;
import reactor.core.publisher.Mono;

/**
 * The transaction lock on one key fingerprint. Every write that decides what a
 * key may authenticate as takes it first: an admin pin, an automatic pin, and a
 * break-glass registration. So a key cannot become a pin and a break-glass
 * credential at once, and two logins cannot each pin it to a different
 * identity. Taken before the audit append's chain lock, as every holder does.
 */
public final class PinKeyLock {

	private PinKeyLock() {
	}

	/** Must run inside a transaction: the lock is released when it ends. */
	public static Mono<Void> acquire(DatabaseClient db, String fingerprint) {
		return db.sql("SELECT pg_advisory_xact_lock(hashtext(:key))").bind("key", "pin:" + fingerprint).fetch()
				.rowsUpdated().then();
	}
}
