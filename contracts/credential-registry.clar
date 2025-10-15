;; Credential Registry Contract
;; Issue and manage verifiable credentials for education, employment, and certifications

;; Constants
(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_UNAUTHORIZED (err u401))
(define-constant ERR_NOT_FOUND (err u404))
(define-constant ERR_INVALID_INPUT (err u400))
(define-constant ERR_CREDENTIAL_REVOKED (err u403))
(define-constant ERR_CREDENTIAL_EXPIRED (err u405))
(define-constant ERR_ISSUER_NOT_AUTHORIZED (err u406))
(define-constant ERR_ALREADY_EXISTS (err u407))
(define-constant ERR_INSUFFICIENT_REPUTATION (err u408))

;; Data Variables
(define-data-var next-credential-id uint u1)
(define-data-var next-issuer-id uint u1)
(define-data-var total-credentials-issued uint u0)
(define-data-var minimum-issuer-reputation uint u50)

;; Data Maps
(define-map authorized-issuers
    { issuer-id: uint }
    {
        issuer-address: principal,
        organization-name: (string-ascii 128),
        issuer-type: (string-ascii 32),
        authorization-level: uint,
        reputation-score: uint,
        credentials-issued: uint,
        is-active: bool,
        registration-date: uint,
        verification-status: (string-ascii 16)
    }
)

(define-map verifiable-credentials
    { credential-id: uint }
    {
        holder: principal,
        issuer-id: uint,
        credential-type: (string-ascii 32),
        credential-data-hash: (buff 32),
        issue-date: uint,
        expiry-date: uint,
        verification-level: uint,
        is-revoked: bool,
        revocation-reason: (string-ascii 64),
        privacy-level: (string-ascii 16)
    }
)

(define-map credential-attributes
    { credential-id: uint, attribute-name: (string-ascii 32) }
    {
        attribute-value-hash: (buff 32),
        is-public: bool,
        verification-required: bool,
        data-type: (string-ascii 16)
    }
)

(define-map holder-permissions
    { holder: principal, verifier: principal }
    {
        allowed-credentials: (list 20 uint),
        permission-expiry: uint,
        access-level: uint,
        purpose: (string-ascii 64),
        granted-date: uint
    }
)

(define-map issuer-specializations
    { issuer-id: uint, specialization: (string-ascii 32) }
    {
        certification-level: uint,
        credentials-in-area: uint,
        average-rating: uint,
        last-updated: uint
    }
)

(define-map credential-endorsements
    { credential-id: uint, endorser: principal }
    {
        endorsement-type: (string-ascii 32),
        endorsement-date: uint,
        endorsement-strength: uint,
        verification-provided: bool
    }
)

;; Public Functions

;; Register as an authorized credential issuer
(define-public (register-issuer
    (organization-name (string-ascii 128))
    (issuer-type (string-ascii 32))
    (authorization-level uint)
    )
    (let (
        (issuer-id (var-get next-issuer-id))
        (current-time burn-block-height)
    )
        (asserts! (> (len organization-name) u0) ERR_INVALID_INPUT)
        (asserts! (or (is-eq issuer-type "university")
                     (is-eq issuer-type "employer")
                     (is-eq issuer-type "government")
                     (is-eq issuer-type "certification-body")
                     (is-eq issuer-type "training-provider")) ERR_INVALID_INPUT)
        (asserts! (<= authorization-level u100) ERR_INVALID_INPUT)
        
        (map-set authorized-issuers
            { issuer-id: issuer-id }
            {
                issuer-address: tx-sender,
                organization-name: organization-name,
                issuer-type: issuer-type,
                authorization-level: authorization-level,
                reputation-score: u50,
                credentials-issued: u0,
                is-active: true,
                registration-date: current-time,
                verification-status: "pending"
            }
        )
        
        (var-set next-issuer-id (+ issuer-id u1))
        (ok issuer-id)
    )
)

;; Issue a new verifiable credential
(define-public (issue-credential
    (holder principal)
    (issuer-id uint)
    (credential-type (string-ascii 32))
    (credential-data-hash (buff 32))
    (expiry-days uint)
    (verification-level uint)
    (privacy-level (string-ascii 16))
    )
    (let (
        (credential-id (var-get next-credential-id))
        (issuer-data (unwrap! (map-get? authorized-issuers { issuer-id: issuer-id }) ERR_NOT_FOUND))
        (current-time burn-block-height)
        (expiry-date (+ current-time (* expiry-days u144)))
    )
        (asserts! (is-eq (get issuer-address issuer-data) tx-sender) ERR_UNAUTHORIZED)
        (asserts! (get is-active issuer-data) ERR_ISSUER_NOT_AUTHORIZED)
        (asserts! (>= (get reputation-score issuer-data) (var-get minimum-issuer-reputation)) ERR_INSUFFICIENT_REPUTATION)
        (asserts! (or (is-eq credential-type "education")
                     (is-eq credential-type "employment")
                     (is-eq credential-type "certification")
                     (is-eq credential-type "identity")
                     (is-eq credential-type "license")) ERR_INVALID_INPUT)
        (asserts! (<= verification-level u5) ERR_INVALID_INPUT)
        (asserts! (> expiry-days u0) ERR_INVALID_INPUT)
        
        (map-set verifiable-credentials
            { credential-id: credential-id }
            {
                holder: holder,
                issuer-id: issuer-id,
                credential-type: credential-type,
                credential-data-hash: credential-data-hash,
                issue-date: current-time,
                expiry-date: expiry-date,
                verification-level: verification-level,
                is-revoked: false,
                revocation-reason: "",
                privacy-level: privacy-level
            }
        )
        
        ;; Update issuer statistics
        (map-set authorized-issuers
            { issuer-id: issuer-id }
            (merge issuer-data {
                credentials-issued: (+ (get credentials-issued issuer-data) u1)
            })
        )
        
        (var-set next-credential-id (+ credential-id u1))
        (var-set total-credentials-issued (+ (var-get total-credentials-issued) u1))
        
        (ok credential-id)
    )
)

;; Add attributes to a credential
(define-public (add-credential-attribute
    (credential-id uint)
    (attribute-name (string-ascii 32))
    (attribute-value-hash (buff 32))
    (is-public bool)
    (verification-required bool)
    (data-type (string-ascii 16))
    )
    (let (
        (credential-data (unwrap! (map-get? verifiable-credentials { credential-id: credential-id }) ERR_NOT_FOUND))
        (issuer-data (unwrap! (map-get? authorized-issuers { issuer-id: (get issuer-id credential-data) }) ERR_NOT_FOUND))
    )
        (asserts! (is-eq (get issuer-address issuer-data) tx-sender) ERR_UNAUTHORIZED)
        (asserts! (not (get is-revoked credential-data)) ERR_CREDENTIAL_REVOKED)
        (asserts! (> (get expiry-date credential-data) burn-block-height) ERR_CREDENTIAL_EXPIRED)
        
        (map-set credential-attributes
            { credential-id: credential-id, attribute-name: attribute-name }
            {
                attribute-value-hash: attribute-value-hash,
                is-public: is-public,
                verification-required: verification-required,
                data-type: data-type
            }
        )
        
        (ok true)
    )
)

;; Grant permission to verifier
(define-public (grant-verification-permission
    (verifier principal)
    (allowed-credentials (list 20 uint))
    (permission-duration uint)
    (access-level uint)
    (purpose (string-ascii 64))
    )
    (let (
        (current-time burn-block-height)
        (permission-expiry (+ current-time (* permission-duration u144)))
    )
        (asserts! (> permission-duration u0) ERR_INVALID_INPUT)
        (asserts! (<= access-level u5) ERR_INVALID_INPUT)
        (asserts! (> (len purpose) u0) ERR_INVALID_INPUT)
        
        (map-set holder-permissions
            { holder: tx-sender, verifier: verifier }
            {
                allowed-credentials: allowed-credentials,
                permission-expiry: permission-expiry,
                access-level: access-level,
                purpose: purpose,
                granted-date: current-time
            }
        )
        
        (ok true)
    )
)

;; Revoke a credential
(define-public (revoke-credential
    (credential-id uint)
    (revocation-reason (string-ascii 64))
    )
    (let (
        (credential-data (unwrap! (map-get? verifiable-credentials { credential-id: credential-id }) ERR_NOT_FOUND))
        (issuer-data (unwrap! (map-get? authorized-issuers { issuer-id: (get issuer-id credential-data) }) ERR_NOT_FOUND))
    )
        (asserts! (or (is-eq (get issuer-address issuer-data) tx-sender)
                     (is-eq (get holder credential-data) tx-sender)) ERR_UNAUTHORIZED)
        (asserts! (not (get is-revoked credential-data)) ERR_CREDENTIAL_REVOKED)
        
        (map-set verifiable-credentials
            { credential-id: credential-id }
            (merge credential-data {
                is-revoked: true,
                revocation-reason: revocation-reason
            })
        )
        
        (ok true)
    )
)

;; Update issuer verification status
(define-public (update-issuer-verification
    (issuer-id uint)
    (verification-status (string-ascii 16))
    (reputation-adjustment int)
    )
    (let (
        (issuer-data (unwrap! (map-get? authorized-issuers { issuer-id: issuer-id }) ERR_NOT_FOUND))
        (current-reputation (get reputation-score issuer-data))
        (new-reputation (if (> reputation-adjustment 0)
                           (+ current-reputation (to-uint reputation-adjustment))
                           (if (> current-reputation (to-uint (- 0 reputation-adjustment)))
                               (- current-reputation (to-uint (- 0 reputation-adjustment)))
                               u0)))
    )
        (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
        (asserts! (or (is-eq verification-status "verified")
                     (is-eq verification-status "pending")
                     (is-eq verification-status "rejected")
                     (is-eq verification-status "suspended")) ERR_INVALID_INPUT)
        
        (map-set authorized-issuers
            { issuer-id: issuer-id }
            (merge issuer-data {
                verification-status: verification-status,
                reputation-score: new-reputation,
                is-active: (not (is-eq verification-status "suspended"))
            })
        )
        
        (ok true)
    )
)

;; Add credential endorsement
(define-public (endorse-credential
    (credential-id uint)
    (endorsement-type (string-ascii 32))
    (endorsement-strength uint)
    (verification-provided bool)
    )
    (let (
        (credential-data (unwrap! (map-get? verifiable-credentials { credential-id: credential-id }) ERR_NOT_FOUND))
        (current-time burn-block-height)
    )
        (asserts! (not (get is-revoked credential-data)) ERR_CREDENTIAL_REVOKED)
        (asserts! (> (get expiry-date credential-data) current-time) ERR_CREDENTIAL_EXPIRED)
        (asserts! (<= endorsement-strength u10) ERR_INVALID_INPUT)
        
        (map-set credential-endorsements
            { credential-id: credential-id, endorser: tx-sender }
            {
                endorsement-type: endorsement-type,
                endorsement-date: current-time,
                endorsement-strength: endorsement-strength,
                verification-provided: verification-provided
            }
        )
        
        (ok true)
    )
)

;; Deactivate issuer
(define-public (deactivate-issuer (issuer-id uint))
    (let (
        (issuer-data (unwrap! (map-get? authorized-issuers { issuer-id: issuer-id }) ERR_NOT_FOUND))
    )
        (asserts! (is-eq (get issuer-address issuer-data) tx-sender) ERR_UNAUTHORIZED)
        
        (map-set authorized-issuers
            { issuer-id: issuer-id }
            (merge issuer-data { is-active: false })
        )
        
        (ok true)
    )
)

;; Read-only Functions

;; Get issuer information
(define-read-only (get-issuer-info (issuer-id uint))
    (map-get? authorized-issuers { issuer-id: issuer-id })
)

;; Get credential information
(define-read-only (get-credential-info (credential-id uint))
    (map-get? verifiable-credentials { credential-id: credential-id })
)

;; Get credential attribute
(define-read-only (get-credential-attribute (credential-id uint) (attribute-name (string-ascii 32)))
    (map-get? credential-attributes { credential-id: credential-id, attribute-name: attribute-name })
)

;; Get holder permissions
(define-read-only (get-holder-permissions (holder principal) (verifier principal))
    (map-get? holder-permissions { holder: holder, verifier: verifier })
)

;; Get credential endorsement
(define-read-only (get-credential-endorsement (credential-id uint) (endorser principal))
    (map-get? credential-endorsements { credential-id: credential-id, endorser: endorser })
)

;; Check if credential is valid
(define-read-only (is-credential-valid (credential-id uint))
    (match (map-get? verifiable-credentials { credential-id: credential-id })
        credential-data (and (not (get is-revoked credential-data))
                           (> (get expiry-date credential-data) burn-block-height))
        false
    )
)

;; Get total credentials issued
(define-read-only (get-total-credentials-issued)
    (var-get total-credentials-issued)
)

;; Get minimum issuer reputation required
(define-read-only (get-minimum-issuer-reputation)
    (var-get minimum-issuer-reputation)
)

;; Verify credential authenticity
(define-read-only (verify-credential-authenticity (credential-id uint) (expected-hash (buff 32)))
    (match (map-get? verifiable-credentials { credential-id: credential-id })
        credential-data (and (is-eq (get credential-data-hash credential-data) expected-hash)
                           (is-credential-valid credential-id))
        false
    )
)

;; Check issuer authorization for credential type
(define-read-only (is-issuer-authorized (issuer-id uint) (credential-type (string-ascii 32)))
    (match (map-get? authorized-issuers { issuer-id: issuer-id })
        issuer-data (and (get is-active issuer-data)
                       (>= (get reputation-score issuer-data) (var-get minimum-issuer-reputation))
                       (is-eq (get verification-status issuer-data) "verified"))
        false
    )
)

