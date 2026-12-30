-- 0204_worker_leases.sql — row leases for the privacy workers.
--
-- Every replica runs the workers, so a request or an outbox event is claimed
-- before it is worked on. The claim used to be a session-level advisory lock,
-- which pinned a pool connection for the whole erasure run (a pool of one
-- deadlocked) and does not survive a transaction-pooling proxy, where lock and
-- unlock may reach different server sessions. A lease is a row write: it holds
-- no connection, and one left by a crashed worker expires by itself.
--
-- Leases compare against the database's clock, never a replica's.

alter table dilion_privacy.personal_data_requests
    add column if not exists lease_token uuid,
    add column if not exists lease_until timestamptz;

alter table dilion_privacy.outbox
    add column if not exists lease_until timestamptz;
