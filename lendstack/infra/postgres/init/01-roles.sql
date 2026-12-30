-- 01-roles.sql: runs as superuser on first init.
--
-- V-06: role passwords come from the environment. They used to be written
-- here in plain text. Needs psql 15+ for \getenv (the image ships psql 16).

\set ON_ERROR_STOP on
\set app_pw ''
\set ro_pw ''
\getenv app_pw APP_DB_PASSWORD
\getenv ro_pw RO_DB_PASSWORD

SELECT length(:'app_pw') >= 16 AND length(:'ro_pw') >= 16 AS passwords_ok \gset
\if :passwords_ok
\else
  DO $$ BEGIN
    RAISE EXCEPTION 'APP_DB_PASSWORD and RO_DB_PASSWORD must be set (16+ characters)';
  END $$;
\endif

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- The app role. It will later be made OWNER of every table (V-30).
-- Migration 001 moves ownership to a separate role.
CREATE ROLE lendstack_app LOGIN PASSWORD :'app_pw';
CREATE ROLE lendstack_ro  LOGIN PASSWORD :'ro_pw';

GRANT CONNECT ON DATABASE lendstack TO lendstack_app, lendstack_ro;
GRANT USAGE   ON SCHEMA public    TO lendstack_app, lendstack_ro;
