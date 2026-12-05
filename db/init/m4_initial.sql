-- Argos AI / M4 Zentrale API und Benachrichtigung: initiales Schema
-- Eigene Tabellen von M4 (Schema m4): users, recipient_groups, recipients, status_rules,
-- notification_log, item_status, audit_log.
-- Die Tabelle public.sources gehoert zwar M4 (nur die API schreibt), liegt aber in m1_initial.sql,
-- weil raw_items darauf verweist.
--
-- Laeuft beim allerersten Start von PostgreSQL (docker-entrypoint-initdb.d, alphabetisch),
-- also nach m1_*, m2_*, m3_*. Nach einer Aenderung: docker compose down -v
--
-- Regeln:
--   * M4 schreibt nur in das Schema m4 und in public.sources. Alles andere wird nur gelesen.
--   * Fremdschluessel nach aussen nur auf public.raw_items(id) (laut M1).
--   * Verweise auf M3 (match_id, risk_assessment_id) sind bewusst ohne Fremdschluessel.
--     M4 liest M3 ausschliesslich ueber die Views m3.findings_current, m3.findings_history, m3.assets_overview.
--   * Abweichung von den Namen im Arbeitspaket: notifications heisst notification_log,
--     alert_status heisst item_status.
--   * Alle Zeitstempel in UTC (timestamptz).

BEGIN;

CREATE SCHEMA IF NOT EXISTS m4;

-- Frueh abbrechen, wenn M1 oder M2 fehlen.
DO $$
BEGIN
    IF to_regclass('public.raw_items') IS NULL OR to_regclass('public.sources') IS NULL THEN
        RAISE EXCEPTION 'M1 tables public.raw_items/public.sources do not exist. Run m1_initial.sql first.';
    END IF;
    -- m4.report_dates liest Cluster und Ereignisse von M2
    IF to_regclass('m2.cluster_members') IS NULL OR to_regclass('m2.event_members') IS NULL THEN
        RAISE EXCEPTION 'M2 tables m2.cluster_members/m2.event_members do not exist. Run m2_initial.sql first.';
    END IF;
END $$;

-- ---------------------------------------------------------------- Hilfsfunktionen

CREATE FUNCTION m4.touch_updated_at() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    NEW.updated_at := now();
    RETURN NEW;
END;
$$;

CREATE FUNCTION m4.forbid_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% ist nur zum Anhaengen gedacht (% nicht erlaubt)', TG_TABLE_NAME, TG_OP;
END;
$$;

-- Reihenfolge der Risikostufen (gleiche Werte wie m3.risk_assessments.risk_level).
-- Damit laesst sich "hoeher als zuletzt gemeldet" direkt in SQL vergleichen.
CREATE FUNCTION m4.risk_rank(level text) RETURNS smallint
LANGUAGE sql IMMUTABLE STRICT AS $$
    SELECT CASE level
        WHEN 'info'     THEN 1
        WHEN 'low'      THEN 2
        WHEN 'medium'   THEN 3
        WHEN 'high'     THEN 4
        WHEN 'critical' THEN 5
    END::smallint;
$$;

-- ---------------------------------------------------------------- users
-- Anmeldung und Rollen. Der erste Admin wird beim Start von M4 aus der .env angelegt
-- (ADMIN_USERNAME, ADMIN_PASSWORD), nie per SQL mit festem Passwort.
-- Rollen:
--   admin   alles, inklusive Quellen, Regeln, Empfaenger, Inventar-Import und Benutzer
--   analyst Meldungen bearbeiten (item_status), Fehlalarme markieren, manuellen Lauf starten
--   viewer  nur lesen

CREATE TABLE m4.users (
    id                 bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username           text        NOT NULL
        CHECK (username ~ '^[A-Za-z0-9._-]{3,64}$'),
    password_hash      text        NOT NULL CHECK (password_hash <> ''),
    role               text        NOT NULL DEFAULT 'viewer'
        CHECK (role IN ('admin', 'analyst', 'viewer')),
    is_active          boolean     NOT NULL DEFAULT true,
    token_version      integer     NOT NULL DEFAULT 0 CHECK (token_version >= 0),
    failed_login_count smallint    NOT NULL DEFAULT 0 CHECK (failed_login_count >= 0),
    must_change_password boolean   NOT NULL DEFAULT false,
    must_change_username boolean   NOT NULL DEFAULT false,
    locked_until       timestamptz,
    last_login_at      timestamptz,
    deleted_at         timestamptz,                       -- geloescht, aber im Audit-Log referenziert: anonymisiert
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE m4.users IS 'Benutzer der Weboberflaeche. Loeschen: ohne Spuren endgueltig, sonst anonymisiert (deleted_at), weil das Audit-Log nur angehaengt wird.';
COMMENT ON COLUMN m4.users.password_hash IS 'Nur gehasht (argon2 oder bcrypt), niemals Klartext.';
COMMENT ON COLUMN m4.users.token_version IS 'Steht im JWT. Erhoehen bei Passwortwechsel, Rollenwechsel oder Deaktivierung: alte Tokens werden ungueltig.';
COMMENT ON COLUMN m4.users.must_change_password IS 'Startpasswort (Zufall oder vom Admin vergeben): bis zur Aenderung sind alle anderen Endpunkte gesperrt.';
COMMENT ON COLUMN m4.users.must_change_username IS 'Nur beim automatisch angelegten Start-Admin: eigener Benutzername bei der ersten Anmeldung.';
COMMENT ON COLUMN m4.users.locked_until IS 'Nach zu vielen Fehlversuchen kurz gesperrt (Brute-Force-Schutz).';

CREATE UNIQUE INDEX users_username_lower_idx ON m4.users (lower(username));

CREATE TRIGGER users_touch_updated_at
    BEFORE UPDATE ON m4.users
    FOR EACH ROW EXECUTE FUNCTION m4.touch_updated_at();

-- ---------------------------------------------------------------- recipient_groups
-- audience entspricht m3.recommendations.audience: die Gruppe bekommt den Text ihrer Zielgruppe.

CREATE TABLE m4.recipient_groups (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name        text        NOT NULL UNIQUE CHECK (name <> ''),
    audience    text        NOT NULL
        CHECK (audience IN ('it_security', 'management', 'executive')),
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

COMMENT ON COLUMN m4.recipient_groups.audience IS 'Muss zu m3.recommendations.audience passen.';

CREATE TRIGGER recipient_groups_touch_updated_at
    BEFORE UPDATE ON m4.recipient_groups
    FOR EACH ROW EXECUTE FUNCTION m4.touch_updated_at();

-- ---------------------------------------------------------------- recipients

CREATE TABLE m4.recipients (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    group_id         bigint      NOT NULL REFERENCES m4.recipient_groups (id) ON DELETE RESTRICT,
    name             text        NOT NULL CHECK (name <> ''),
    channel          text        NOT NULL
        CONSTRAINT recipients_channel_check CHECK (channel IN ('email', 'telegram', 'webhook')),
    email            text
        CHECK (email ~ '^[^@\s]+@[^@\s]+$'),
    telegram_chat_id text,
    webhook_url      text
        CHECK (webhook_url ~ '^https://'),
    webhook_format   text        NOT NULL DEFAULT 'generic'
        CHECK (webhook_format IN ('teams', 'discord', 'slack', 'mattermost', 'generic')),
    -- Wovon der Empfaenger erfaehrt (bisher eigene Tabelle notification_rules)
    min_risk_level   text        NOT NULL DEFAULT 'high'
        CONSTRAINT recipients_min_risk_level_check CHECK (min_risk_level IN ('critical', 'high', 'medium', 'low', 'info')),
    timing           text        NOT NULL DEFAULT 'immediate'
        CONSTRAINT recipients_timing_check CHECK (timing IN ('immediate', 'daily', 'weekly')),
    notify_resolved  boolean     NOT NULL DEFAULT false,
    -- Zustaendigkeit: leer (alle NULL) = alle Systeme. Sonst Treffer auf einem dieser Systeme (asset_key aus dem
    -- Inventar), Systemarten oder Teams (owner_team). Keine Fremdschluessel auf M3, asset_key bleibt beim CSV-Import stabil.
    scope_asset_keys  text[]     CHECK (cardinality(scope_asset_keys) > 0),
    scope_asset_types text[]     CHECK (cardinality(scope_asset_types) > 0),
    scope_owner_teams text[]     CHECK (cardinality(scope_owner_teams) > 0),
    is_active        boolean     NOT NULL DEFAULT true,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    -- Genau eine Adresse, passend zum Kanal
    CONSTRAINT recipients_channel_address CHECK (
        num_nonnulls(email, telegram_chat_id, webhook_url) = 1
        AND (channel <> 'email' OR email IS NOT NULL)
        AND (channel <> 'telegram' OR telegram_chat_id IS NOT NULL)
        AND (channel <> 'webhook' OR webhook_url IS NOT NULL))
);

COMMENT ON TABLE m4.recipients IS 'Ein Empfaenger = ein Kanal mit eigener Einstellung (ab welcher Stufe, wie oft, Entwarnung). Die Gruppe bestimmt nur die Zielgruppe des Textes. Deaktivieren statt loeschen, notification_log verweist darauf.';
COMMENT ON COLUMN m4.recipients.webhook_url IS 'Geheimnis: in der Oberflaeche nur maskiert anzeigen, nie ins Audit-Log oder in Fehlermeldungen schreiben.';
COMMENT ON COLUMN m4.recipients.webhook_format IS 'Bestimmt das JSON-Format der Nachricht (Teams, Discord, Slack und Mattermost erwarten unterschiedliche Felder).';
COMMENT ON COLUMN m4.recipients.min_risk_level IS 'Benachrichtigt wird ab dieser Stufe (risk_rank >= m4.risk_rank(min_risk_level)).';
COMMENT ON COLUMN m4.recipients.scope_asset_keys IS 'Nur Treffer auf diesen Systemen (asset_key). Zusammen mit den anderen scope_*-Spalten: einer muss passen.';
COMMENT ON COLUMN m4.recipients.notify_resolved IS 'Auch Entwarnung senden, wenn ein gemeldeter Treffer in M3 erledigt ist (status = resolved).';

CREATE INDEX recipients_group_id_idx ON m4.recipients (group_id);

CREATE TRIGGER recipients_touch_updated_at
    BEFORE UPDATE ON m4.recipients
    FOR EACH ROW EXECUTE FUNCTION m4.touch_updated_at();

-- ---------------------------------------------------------------- notification_log
-- Versandprotokoll. Verhindert Doppelmeldungen und haelt gesammelte Meldungen (daily/weekly) bis zum Versand vor.
--
-- Genau einmal: M3 legt bei JEDER Aenderung der Eingangswerte (z. B. neuer EPSS-Wert) eine neue
-- risk_assessment_id an. Deshalb ist nicht die Bewertung, sondern der Treffer (match_id) der Schluessel:
--   * alert:    nur senden, wenn fuer (match_id, recipient_id, channel) noch kein alert existiert
--               oder risk_rank hoeher ist als der hoechste bisher gemeldete (Eskalation, z. B. neu in KEV).
--   * resolved: einmal je Bewertung, die erledigt wurde (oeffnet M3 den Treffer wieder, gibt es eine neue Bewertung).
-- Die Eskalationspruefung macht /notify; die UNIQUE-Bedingung ist die harte Sicherung gegen Doppelversand.
--
-- match_id und risk_assessment_id verweisen logisch auf M3, bewusst ohne Fremdschluessel.

CREATE TABLE m4.notification_log (
    id                 bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind               text        NOT NULL DEFAULT 'alert'
        CHECK (kind IN ('alert', 'resolved')),
    match_id           bigint      NOT NULL,
    risk_assessment_id bigint      NOT NULL,
    raw_item_id        bigint      REFERENCES public.raw_items (id) ON DELETE RESTRICT,  -- NULL = Inventarfund ohne Meldung
    risk_level         text        NOT NULL
        CHECK (risk_level IN ('critical', 'high', 'medium', 'low', 'info')),
    risk_rank          smallint    GENERATED ALWAYS AS (m4.risk_rank(risk_level)) STORED,
    -- NULL = Empfaenger wurde inzwischen geloescht (der Eintrag bleibt als Versandnachweis)
    recipient_id       bigint      REFERENCES m4.recipients (id) ON DELETE SET NULL,
    channel            text        NOT NULL
        CHECK (channel IN ('email', 'telegram', 'webhook')),
    status             text        NOT NULL DEFAULT 'queued'
        CHECK (status IN ('queued', 'sent', 'failed', 'skipped')),
    scheduled_for      timestamptz NOT NULL DEFAULT now(),
    attempts           smallint    NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at    timestamptz,
    digest_id          uuid,
    error_message      text,
    created_at         timestamptz NOT NULL DEFAULT now(),
    sent_at            timestamptz,
    UNIQUE (risk_assessment_id, recipient_id, channel, kind),
    CHECK ((status = 'sent') = (sent_at IS NOT NULL)),
    CHECK (status NOT IN ('failed', 'skipped') OR error_message IS NOT NULL)
);

COMMENT ON COLUMN m4.notification_log.raw_item_id IS 'NULL bei Inventarfunden. /notify sendet nur sofort, wenn m3.findings_current.immediate_notify wahr ist.';
COMMENT ON COLUMN m4.notification_log.scheduled_for IS 'Wann der Eintrag faellig ist: sofort bei immediate, naechster Tages- bzw. Wochentermin bei daily/weekly.';
COMMENT ON COLUMN m4.notification_log.next_attempt_at IS 'Nach einem Fehlschlag: frueheste naechste Wiederholung. NULL = keine weitere Wiederholung.';
COMMENT ON COLUMN m4.notification_log.digest_id IS 'Gleiche ID = in derselben Sammelnachricht verschickt.';
COMMENT ON COLUMN m4.notification_log.error_message IS 'Vor dem Speichern bereinigen (keine Tokens, keine URLs mit Schluessel). Bei skipped der Grund, z. B. Empfaenger ohne E-Mail-Adresse.';

-- Faellige Eintraege fuer /notify
CREATE INDEX notification_log_due_idx ON m4.notification_log (scheduled_for) WHERE status = 'queued';
CREATE INDEX notification_log_retry_idx ON m4.notification_log (next_attempt_at) WHERE status = 'failed';
-- Eskalationspruefung: hoechste bisher gemeldete Stufe je Treffer, Empfaenger und Kanal
CREATE INDEX notification_log_match_idx ON m4.notification_log (match_id, recipient_id, channel, kind, risk_rank);
CREATE INDEX notification_log_recipient_idx ON m4.notification_log (recipient_id);

-- ---------------------------------------------------------------- item_status
-- Bearbeitungsstatus je Meldung. Eigene Tabelle, weil raw_items M1 gehoert.
-- Keine Zeile = Status "new". Aenderungen stehen zusaetzlich im audit_log.
-- Eine Zeile gehoert entweder zu einer Meldung (raw_item_id) oder zu einem Inventarfund ohne Meldung
-- (match_id aus m3, wie bei notification_log ohne Fremdschluessel).

CREATE TABLE m4.item_status (
    id          bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    raw_item_id bigint      UNIQUE REFERENCES public.raw_items (id) ON DELETE CASCADE,
    match_id    bigint      UNIQUE,
    status      text        NOT NULL DEFAULT 'new'
        CHECK (status IN ('new', 'in_progress', 'done', 'irrelevant')),
    note        text,
    updated_by  bigint      REFERENCES m4.users (id) ON DELETE RESTRICT,
    updated_at  timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE m4.item_status ADD CONSTRAINT item_status_one_target CHECK (num_nonnulls(raw_item_id, match_id) = 1);

COMMENT ON TABLE m4.item_status IS 'Feedback je Meldung oder Inventarfund, kann spaeter zur Verbesserung der Bewertung genutzt werden.';

CREATE INDEX item_status_status_idx ON m4.item_status (status);

CREATE TRIGGER item_status_touch_updated_at
    BEFORE UPDATE ON m4.item_status
    FOR EACH ROW EXECUTE FUNCTION m4.touch_updated_at();

-- ---------------------------------------------------------------- status_rules
-- Automatische Bearbeitung: Meldungen, auf die alle gesetzten Bedingungen zutreffen, bekommen den Zielstatus.
-- Leere Bedingung = egal. Standardmaessig nur Meldungen mit Status "new", damit Handarbeit nie ueberschrieben wird.
-- Angewendet von M4 (POST /status-rules/run, n8n alle 15 Minuten) und per Knopf in der Oberflaeche.

CREATE TABLE m4.status_rules (
    id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name           text        NOT NULL CHECK (btrim(name) <> ''),
    is_active      boolean     NOT NULL DEFAULT true,
    from_status    text        NOT NULL DEFAULT 'new'
        CHECK (from_status IN ('new', 'open')),           -- open = new oder in_progress
    target_status  text        NOT NULL
        CHECK (target_status IN ('in_progress', 'done', 'irrelevant')),
    -- Alter kalendergenau, Bezug: first_known = fruehestes belegtes Datum (m4.report_dates), report = nur diese Meldung
    min_age_amount integer     CHECK (min_age_amount > 0),
    min_age_unit   text        NOT NULL DEFAULT 'days'
        CHECK (min_age_unit IN ('days', 'weeks', 'months', 'years')),
    age_basis      text        NOT NULL DEFAULT 'first_known'
        CHECK (age_basis IN ('first_known', 'report')),
    max_trust      numeric(3,2) CHECK (max_trust > 0 AND max_trust <= 1),   -- trust_score < max_trust
    trust_labels   text[]      CHECK (trust_labels <@ ARRAY['CONFIRMED', 'UNCONFIRMED', 'CONTRADICTORY']),
    categories     text[]      CHECK (categories <@ ARRAY['VULNERABILITY', 'ATTACK', 'OUTAGE', 'REGULATION', 'GEOPOLITICS', 'OTHER']),
    affected       boolean,                                -- true: nur mit offenen Treffern, false: nur ohne
    -- Wie oft n8n die Regel anwendet (always = bei jedem Lauf, alle 15 Minuten)
    schedule       text        NOT NULL DEFAULT 'daily'
        CHECK (schedule IN ('always', 'hourly', 'daily', 'weekly', 'monthly')),
    last_run_at    timestamptz,
    last_run_count integer,
    created_by     bigint      REFERENCES m4.users (id) ON DELETE RESTRICT,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    -- Eine Regel ohne Bedingung wuerde alle Meldungen treffen
    CONSTRAINT status_rules_condition_check
        CHECK (num_nonnulls(min_age_amount, max_trust, trust_labels, categories, affected) >= 1)
);

COMMENT ON TABLE m4.status_rules IS 'Automatische Bearbeitung von Meldungen (Bearbeitungsstatus in item_status). Alle gesetzten Bedingungen muessen zutreffen.';

CREATE TRIGGER status_rules_touch_updated_at
    BEFORE UPDATE ON m4.status_rules
    FOR EACH ROW EXECUTE FUNCTION m4.touch_updated_at();

-- ---------------------------------------------------------------- report_dates
-- Seit wann ist der Sachverhalt einer Meldung bekannt? Fruehestes belegtes Datum aus: Veroeffentlichung der Meldung,
-- CVE-Veroeffentlichung (NVD), Aufnahme in CISA KEV, fruehere Meldungen im selben M2-Cluster, Beginn des Ereignisses (M2).
-- Ein Abrufzeitpunkt (fetched_at) zaehlt nie. Nur lesend auf M1 und M2, genutzt fuer Regeln und die Detailansicht.

CREATE VIEW m4.report_dates AS
SELECT r.id AS raw_item_id,
       r.published_at,
       c.cve_published_at,
       c.kev_added_at,
       cl.cluster_first_at,
       ev.event_start_at,
       d.first_known_at,
       d.first_known_source
  FROM public.raw_items r
  LEFT JOIN LATERAL (
        SELECT min(cf.published_at) AS cve_published_at, min(cf.kev_date_added)::timestamptz AS kev_added_at
          FROM public.cve_facts cf WHERE cf.cve_id = ANY (r.cve_ids)) c ON true
  LEFT JOIN LATERAL (
        SELECT min(o.published_at) AS cluster_first_at
          FROM m2.cluster_members me
          JOIN m2.cluster_members om ON om.cluster_id = me.cluster_id
          JOIN public.raw_items o    ON o.id = om.raw_item_id
         WHERE me.raw_item_id = r.id) cl ON true
  LEFT JOIN LATERAL (
        SELECT min(e.occurred_start_at) AS event_start_at
          FROM m2.event_members em JOIN m2.events e ON e.id = em.event_id
         WHERE em.raw_item_id = r.id) ev ON true
  LEFT JOIN LATERAL (
        SELECT x.at AS first_known_at, x.src AS first_known_source
          FROM (VALUES (r.published_at, 'report'), (c.cve_published_at, 'cve'), (c.kev_added_at, 'kev'),
                       (cl.cluster_first_at, 'cluster'), (ev.event_start_at, 'event')) AS x (at, src)
         WHERE x.at IS NOT NULL
         ORDER BY x.at
         LIMIT 1) d ON true;

COMMENT ON VIEW m4.report_dates IS 'Fruehestes belegtes Datum je Meldung (first_known_at) mit Herkunft (first_known_source).';

-- ---------------------------------------------------------------- audit_log
-- Aenderungen an Quellen, Regeln, Empfaengern, Inventar, Benutzern sowie Anmeldungen. Nur anhaengen.
-- username ist ein Schnappschuss, damit der Eintrag auch bei geaendertem Benutzernamen lesbar bleibt.

CREATE TABLE m4.audit_log (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id    bigint      REFERENCES m4.users (id) ON DELETE RESTRICT,
    username   text,
    action     text        NOT NULL
        CHECK (action IN (
            'create', 'update', 'delete', 'import',
            'login', 'login_failed', 'logout', 'password_change',
            'run_now', 'suppress', 'unsuppress', 'test_notification'
        )),
    entity     text        NOT NULL CHECK (entity <> ''),
    entity_id  text,
    details    jsonb       NOT NULL DEFAULT '{}'
        CHECK (jsonb_typeof(details) = 'object'),
    ip_address inet,
    created_at timestamptz NOT NULL DEFAULT now()
);

COMMENT ON COLUMN m4.audit_log.details IS 'Alter und neuer Wert. Niemals Passwoerter, Hashes, Tokens oder Webhook-URLs.';

CREATE INDEX audit_log_created_at_idx ON m4.audit_log (created_at DESC);
CREATE INDEX audit_log_entity_idx ON m4.audit_log (entity, entity_id);
CREATE INDEX audit_log_user_id_idx ON m4.audit_log (user_id);

CREATE TRIGGER audit_log_append_only
    BEFORE UPDATE OR DELETE ON m4.audit_log
    FOR EACH ROW EXECUTE FUNCTION m4.forbid_change();

-- ---------------------------------------------------------------- Startdaten
-- Die drei Zielgruppen der Empfehlungstexte (m3.recommendations.audience). Empfaenger pflegt der Admin in der Oberflaeche.

INSERT INTO m4.recipient_groups (name, audience) VALUES
    ('IT-Security',        'it_security'),
    ('Management',         'management'),
    ('Geschaeftsfuehrung', 'executive');

COMMIT;
