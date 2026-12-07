-- Which replica serves each customer's conversation (mandates, provenance live in its memory).
-- A request for a customer leased by another replica is refused until the lease lapses.
CREATE TABLE customer_leases (customer TEXT PRIMARY KEY, replica TEXT NOT NULL, expires_at INTEGER NOT NULL)
