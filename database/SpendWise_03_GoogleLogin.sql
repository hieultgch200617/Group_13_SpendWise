-- Migration for Google sign-in.
-- Run this ONCE on a database that was created from the old SpendWise_01_Schema.sql
-- (for example the TiDB Cloud database used by the deployed site).
-- A fresh install from the updated SpendWise_01_Schema.sql does not need it.

USE spendwise;

-- Accounts created with Google have no password
ALTER TABLE users MODIFY password_hash VARCHAR(255) NULL;

-- Google's stable user id ("sub" claim)
ALTER TABLE users ADD COLUMN google_id VARCHAR(64) NULL AFTER password_hash;
ALTER TABLE users ADD UNIQUE KEY uq_users_google_id (google_id);
