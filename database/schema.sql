CREATE DATABASE IF NOT EXISTS pki_manager
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

USE pki_manager;


-- =========================================================
-- CERTIFICATE AUTHORITIES
-- =========================================================

CREATE TABLE IF NOT EXISTS certificate_authorities (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,

    common_name VARCHAR(255) NOT NULL,

    ca_type ENUM(
        'ROOT',
        'INTERMEDIATE'
    ) NOT NULL,

    subject_dn TEXT NOT NULL,

    issuer_dn TEXT NOT NULL,

    serial_number VARCHAR(100) NOT NULL,

    certificate_path VARCHAR(500) NOT NULL,

    private_key_path VARCHAR(500) NOT NULL,

    fingerprint_sha256 VARCHAR(95) NOT NULL,

    valid_from DATETIME NOT NULL,

    valid_until DATETIME NOT NULL,

    is_trusted BOOLEAN NOT NULL DEFAULT FALSE,

    parent_ca_id BIGINT UNSIGNED NULL,

    created_at TIMESTAMP
        NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT uq_ca_serial
        UNIQUE (serial_number),

    CONSTRAINT uq_ca_fingerprint
        UNIQUE (fingerprint_sha256),

    CONSTRAINT fk_ca_parent
        FOREIGN KEY (parent_ca_id)
        REFERENCES certificate_authorities(id)
        ON DELETE RESTRICT
        ON UPDATE CASCADE,

    INDEX idx_ca_type (ca_type),

    INDEX idx_ca_parent (parent_ca_id),

    INDEX idx_ca_trusted (is_trusted)
) ENGINE=InnoDB;


-- =========================================================
-- ISSUED CERTIFICATES
-- =========================================================

CREATE TABLE IF NOT EXISTS certificates (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,

    common_name VARCHAR(255) NOT NULL,

    certificate_type ENUM(
        'SERVER',
        'USER'
    ) NOT NULL,

    subject_dn TEXT NOT NULL,

    issuer_dn TEXT NOT NULL,

    serial_number VARCHAR(100) NOT NULL,

    certificate_path VARCHAR(500) NOT NULL,

    private_key_path VARCHAR(500) NOT NULL,

    fingerprint_sha256 VARCHAR(95) NOT NULL,

    valid_from DATETIME NOT NULL,

    valid_until DATETIME NOT NULL,

    rsa_key_size INT UNSIGNED NOT NULL,

    signature_algorithm VARCHAR(100) NOT NULL,

    status ENUM(
        'ACTIVE',
        'REVOKED',
        'EXPIRED'
    ) NOT NULL DEFAULT 'ACTIVE',

    issuer_ca_id BIGINT UNSIGNED NOT NULL,

    created_at TIMESTAMP
        NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT uq_certificate_serial
        UNIQUE (serial_number),

    CONSTRAINT uq_certificate_fingerprint
        UNIQUE (fingerprint_sha256),

    CONSTRAINT fk_certificate_issuer
        FOREIGN KEY (issuer_ca_id)
        REFERENCES certificate_authorities(id)
        ON DELETE RESTRICT
        ON UPDATE CASCADE,

    INDEX idx_certificate_type (
        certificate_type
    ),

    INDEX idx_certificate_status (
        status
    ),

    INDEX idx_certificate_issuer (
        issuer_ca_id
    ),

    INDEX idx_certificate_common_name (
        common_name
    )
) ENGINE=InnoDB;


-- =========================================================
-- REVOCATIONS
-- =========================================================

CREATE TABLE IF NOT EXISTS revocations (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,

    certificate_id BIGINT UNSIGNED NOT NULL,

    serial_number VARCHAR(100) NOT NULL,

    revocation_date DATETIME NOT NULL,

    reason ENUM(
        'UNSPECIFIED',
        'KEY_COMPROMISE',
        'CA_COMPROMISE',
        'AFFILIATION_CHANGED',
        'SUPERSEDED',
        'CESSATION_OF_OPERATION',
        'CERTIFICATE_HOLD',
        'PRIVILEGE_WITHDRAWN'
    ) NOT NULL DEFAULT 'UNSPECIFIED',

    crl_path VARCHAR(500) NULL,

    created_at TIMESTAMP
        NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT uq_revocation_certificate
        UNIQUE (certificate_id),

    CONSTRAINT uq_revocation_serial
        UNIQUE (serial_number),

    CONSTRAINT fk_revocation_certificate
        FOREIGN KEY (certificate_id)
        REFERENCES certificates(id)
        ON DELETE RESTRICT
        ON UPDATE CASCADE,

    INDEX idx_revocation_date (
        revocation_date
    )
) ENGINE=InnoDB;


-- =========================================================
-- VERIFICATION HISTORY
-- =========================================================

CREATE TABLE IF NOT EXISTS verification_history (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,

    certificate_id BIGINT UNSIGNED NULL,

    certificate_serial VARCHAR(100) NULL,

    certificate_fingerprint VARCHAR(95) NULL,

    cryptographically_valid BOOLEAN
        NOT NULL DEFAULT FALSE,

    trusted BOOLEAN
        NOT NULL DEFAULT FALSE,

    final_result ENUM(
        'TRUSTED',
        'EXPIRED',
        'NOT_YET_VALID',
        'REVOKED',
        'ALTERED_TAMPERED',
        'INVALID_SIGNATURE',
        'INCOMPLETE_CHAIN',
        'UNTRUSTED',
        'INVALID_CERTIFICATE'
    ) NOT NULL,

    failed_check VARCHAR(255) NULL,

    reason TEXT NULL,

    verification_details JSON NULL,

    verified_at TIMESTAMP
        NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT fk_verification_certificate
        FOREIGN KEY (certificate_id)
        REFERENCES certificates(id)
        ON DELETE SET NULL
        ON UPDATE CASCADE,

    INDEX idx_verification_certificate (
        certificate_id
    ),

    INDEX idx_verification_result (
        final_result
    ),

    INDEX idx_verification_date (
        verified_at
    )
) ENGINE=InnoDB;


-- =========================================================
-- AUDIT EVENTS
-- =========================================================

CREATE TABLE IF NOT EXISTS audit_events (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,

    event_type VARCHAR(100) NOT NULL,

    entity_type VARCHAR(100) NULL,

    entity_id BIGINT UNSIGNED NULL,

    description TEXT NOT NULL,

    event_details JSON NULL,

    created_at TIMESTAMP
        NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    INDEX idx_audit_event_type (
        event_type
    ),

    INDEX idx_audit_created_at (
        created_at
    ),

    INDEX idx_audit_entity (
        entity_type,
        entity_id
    )
) ENGINE=InnoDB;