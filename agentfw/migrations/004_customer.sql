-- Which customer a held/scheduled call or an audit entry belongs to (the API key's user).
-- Rows from before this migration get '' (the open demo). Their freezes still hold for every customer.
ALTER TABLE approvals ADD COLUMN customer TEXT NOT NULL DEFAULT '';
CREATE INDEX approvals_customer ON approvals (customer, status);
ALTER TABLE audit_log ADD COLUMN customer TEXT NOT NULL DEFAULT '';
CREATE INDEX audit_log_customer ON audit_log (customer, seq)
