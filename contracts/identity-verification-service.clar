;; Identity Verification Service Contract
;; Perform KYC/AML compliance checks and manage identity verification processes

;; Constants
(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_UNAUTHORIZED (err u401))
(define-constant ERR_NOT_FOUND (err u404))
(define-constant ERR_INVALID_INPUT (err u400))
(define-constant ERR_VERIFICATION_FAILED (err u403))
(define-constant ERR_INSUFFICIENT_REPUTATION (err u405))
(define-constant ERR_VERIFICATION_EXPIRED (err u406))
(define-constant ERR_ALREADY_VERIFIED (err u407))
(define-constant ERR_COMPLIANCE_VIOLATION (err u408))

;; Data Variables
(define-data-var next-verification-id uint u1)
(define-data-var next-verifier-id uint u1)
(define-data-var total-verifications-performed uint u0)
(define-data-var base-reputation-score uint u100)
(define-data-var verification-fee uint u1000000) ;; 1 STX in microSTX

;; Data Maps
(define-map trusted-verifiers
    { verifier-id: uint }
    {
        verifier-address: principal,
        organization-name: (string-ascii 128),
        verifier-type: (string-ascii 32),
        trust-score: uint,
        verifications-performed: uint,
        success-rate: uint,
        is-active: bool,
        registration-date: uint,
        specializations: (list 10 (string-ascii 32))
    }
)

(define-map identity-verifications
    { verification-id: uint }
    {
        subject: principal,
        verifier-id: uint,
        verification-type: (string-ascii 32),
        verification-level: uint,
        verification-status: (string-ascii 16),
        verification-date: uint,
        expiry-date: uint,
        compliance-flags: (list 10 (string-ascii 32)),
        risk-score: uint,
        verification-hash: (buff 32)
    }
)

(define-map identity-claims
    { subject: principal, claim-type: (string-ascii 32) }
    {
        claim-value-hash: (buff 32),
        verification-status: (string-ascii 16),
        verifier-id: uint,
        verification-date: uint,
        confidence-score: uint,
        supporting-documents: (list 5 (buff 32))
    }
)

(define-map reputation-scores
    { subject: principal }
    {
        overall-score: uint,
        kyc-status: (string-ascii 16),
        aml-status: (string-ascii 16),
        verification-count: uint,
        last-updated: uint,
        risk-level: (string-ascii 16),
        compliance-history: (list 20 uint)
    }
)

(define-map compliance-checks
    { check-id: uint }
    {
        subject: principal,
        check-type: (string-ascii 32),
        check-result: (string-ascii 16),
        check-date: uint,
        verifier-id: uint,
        risk-indicators: (list 10 (string-ascii 32)),
        remediation-required: bool
    }
)

(define-map verification-requests
    { request-id: uint }
    {
        requester: principal,
        subject: principal,
        verification-type: (string-ascii 32),
        requested-data: (list 10 (string-ascii 32)),
        purpose: (string-ascii 128),
        request-date: uint,
        status: (string-ascii 16),
        expiry-date: uint
    }
)

;; Public Functions

;; Register as a trusted verifier
(define-public (register-verifier
    (organization-name (string-ascii 128))
    (verifier-type (string-ascii 32))
    (specializations (list 10 (string-ascii 32)))
    )
    (let (
        (verifier-id (var-get next-verifier-id))
        (current-time burn-block-height)
    )
        (asserts! (> (len organization-name) u0) ERR_INVALID_INPUT)
        (asserts! (or (is-eq verifier-type "kyc-provider")
                     (is-eq verifier-type "aml-specialist")
                     (is-eq verifier-type "government-agency")
                     (is-eq verifier-type "financial-institution")
                     (is-eq verifier-type "identity-service")) ERR_INVALID_INPUT)
        (asserts! (> (len specializations) u0) ERR_INVALID_INPUT)
        
        (map-set trusted-verifiers
            { verifier-id: verifier-id }
            {
                verifier-address: tx-sender,
                organization-name: organization-name,
                verifier-type: verifier-type,
                trust-score: (var-get base-reputation-score),
                verifications-performed: u0,
                success-rate: u100,
                is-active: true,
                registration-date: current-time,
                specializations: specializations
            }
        )
        
        (var-set next-verifier-id (+ verifier-id u1))
        (ok verifier-id)
    )
)

;; Perform identity verification
(define-public (perform-verification
    (subject principal)
    (verifier-id uint)
    (verification-type (string-ascii 32))
    (verification-level uint)
    (expiry-days uint)
    (verification-hash (buff 32))
    (risk-score uint)
    (compliance-flags (list 10 (string-ascii 32)))
    )
    (let (
        (verification-id (var-get next-verification-id))
        (verifier-data (unwrap! (map-get? trusted-verifiers { verifier-id: verifier-id }) ERR_NOT_FOUND))
        (current-time burn-block-height)
        (expiry-date (+ current-time (* expiry-days u144)))
        (subject-reputation (default-to 
            { overall-score: (var-get base-reputation-score), kyc-status: "unverified", aml-status: "unverified", 
              verification-count: u0, last-updated: current-time, risk-level: "unknown", compliance-history: (list) }
            (map-get? reputation-scores { subject: subject })))
    )
        (asserts! (is-eq (get verifier-address verifier-data) tx-sender) ERR_UNAUTHORIZED)
        (asserts! (get is-active verifier-data) ERR_UNAUTHORIZED)
        (asserts! (or (is-eq verification-type "basic-kyc")
                     (is-eq verification-type "enhanced-kyc")
                     (is-eq verification-type "aml-check")
                     (is-eq verification-type "pep-screening")
                     (is-eq verification-type "sanctions-check")
                     (is-eq verification-type "identity-proofing")) ERR_INVALID_INPUT)
        (asserts! (<= verification-level u5) ERR_INVALID_INPUT)
        (asserts! (<= risk-score u100) ERR_INVALID_INPUT)
        (asserts! (> expiry-days u0) ERR_INVALID_INPUT)
        
        ;; Create verification record
        (map-set identity-verifications
            { verification-id: verification-id }
            {
                subject: subject,
                verifier-id: verifier-id,
                verification-type: verification-type,
                verification-level: verification-level,
                verification-status: "completed",
                verification-date: current-time,
                expiry-date: expiry-date,
                compliance-flags: compliance-flags,
                risk-score: risk-score,
                verification-hash: verification-hash
            }
        )
        
        ;; Update subject reputation
        (map-set reputation-scores
            { subject: subject }
            (merge subject-reputation {
                verification-count: (+ (get verification-count subject-reputation) u1),
                last-updated: current-time,
                overall-score: (calculate-reputation-adjustment (get overall-score subject-reputation) risk-score),
                risk-level: (determine-risk-level risk-score)
            })
        )
        
        ;; Update verifier statistics
        (map-set trusted-verifiers
            { verifier-id: verifier-id }
            (merge verifier-data {
                verifications-performed: (+ (get verifications-performed verifier-data) u1)
            })
        )
        
        (var-set next-verification-id (+ verification-id u1))
        (var-set total-verifications-performed (+ (var-get total-verifications-performed) u1))
        
        (ok verification-id)
    )
)

;; Submit identity claim for verification
(define-public (submit-identity-claim
    (claim-type (string-ascii 32))
    (claim-value-hash (buff 32))
    (supporting-documents (list 5 (buff 32)))
    )
    (let (
        (current-time burn-block-height)
    )
        (asserts! (or (is-eq claim-type "full-name")
                     (is-eq claim-type "date-of-birth")
                     (is-eq claim-type "address")
                     (is-eq claim-type "nationality")
                     (is-eq claim-type "government-id")
                     (is-eq claim-type "employment")
                     (is-eq claim-type "education")) ERR_INVALID_INPUT)
        (asserts! (> (len supporting-documents) u0) ERR_INVALID_INPUT)
        
        (map-set identity-claims
            { subject: tx-sender, claim-type: claim-type }
            {
                claim-value-hash: claim-value-hash,
                verification-status: "pending",
                verifier-id: u0,
                verification-date: u0,
                confidence-score: u0,
                supporting-documents: supporting-documents
            }
        )
        
        (ok true)
    )
)

;; Verify an identity claim
(define-public (verify-identity-claim
    (subject principal)
    (claim-type (string-ascii 32))
    (verifier-id uint)
    (confidence-score uint)
    (verification-status (string-ascii 16))
    )
    (let (
        (claim-data (unwrap! (map-get? identity-claims { subject: subject, claim-type: claim-type }) ERR_NOT_FOUND))
        (verifier-data (unwrap! (map-get? trusted-verifiers { verifier-id: verifier-id }) ERR_NOT_FOUND))
        (current-time burn-block-height)
    )
        (asserts! (is-eq (get verifier-address verifier-data) tx-sender) ERR_UNAUTHORIZED)
        (asserts! (get is-active verifier-data) ERR_UNAUTHORIZED)
        (asserts! (is-eq (get verification-status claim-data) "pending") ERR_ALREADY_VERIFIED)
        (asserts! (<= confidence-score u100) ERR_INVALID_INPUT)
        (asserts! (or (is-eq verification-status "verified")
                     (is-eq verification-status "rejected")
                     (is-eq verification-status "requires-review")) ERR_INVALID_INPUT)
        
        (map-set identity-claims
            { subject: subject, claim-type: claim-type }
            (merge claim-data {
                verification-status: verification-status,
                verifier-id: verifier-id,
                verification-date: current-time,
                confidence-score: confidence-score
            })
        )
        
        (ok true)
    )
)

;; Perform compliance check
(define-public (perform-compliance-check
    (subject principal)
    (check-type (string-ascii 32))
    (verifier-id uint)
    (risk-indicators (list 10 (string-ascii 32)))
    (remediation-required bool)
    )
    (let (
        (check-id (var-get next-verification-id))
        (verifier-data (unwrap! (map-get? trusted-verifiers { verifier-id: verifier-id }) ERR_NOT_FOUND))
        (current-time burn-block-height)
        (check-result (if (> (len risk-indicators) u0) "flagged" "clear"))
    )
        (asserts! (is-eq (get verifier-address verifier-data) tx-sender) ERR_UNAUTHORIZED)
        (asserts! (get is-active verifier-data) ERR_UNAUTHORIZED)
        (asserts! (or (is-eq check-type "sanctions")
                     (is-eq check-type "pep")
                     (is-eq check-type "adverse-media")
                     (is-eq check-type "watchlist")
                     (is-eq check-type "criminal-background")) ERR_INVALID_INPUT)
        
        (map-set compliance-checks
            { check-id: check-id }
            {
                subject: subject,
                check-type: check-type,
                check-result: check-result,
                check-date: current-time,
                verifier-id: verifier-id,
                risk-indicators: risk-indicators,
                remediation-required: remediation-required
            }
        )
        
        (var-set next-verification-id (+ check-id u1))
        (ok check-id)
    )
)

;; Request verification from another party
(define-public (request-verification
    (subject principal)
    (verification-type (string-ascii 32))
    (requested-data (list 10 (string-ascii 32)))
    (purpose (string-ascii 128))
    (validity-days uint)
    )
    (let (
        (request-id (var-get next-verification-id))
        (current-time burn-block-height)
        (expiry-date (+ current-time (* validity-days u144)))
    )
        (asserts! (> (len purpose) u0) ERR_INVALID_INPUT)
        (asserts! (> (len requested-data) u0) ERR_INVALID_INPUT)
        (asserts! (> validity-days u0) ERR_INVALID_INPUT)
        
        (map-set verification-requests
            { request-id: request-id }
            {
                requester: tx-sender,
                subject: subject,
                verification-type: verification-type,
                requested-data: requested-data,
                purpose: purpose,
                request-date: current-time,
                status: "pending",
                expiry-date: expiry-date
            }
        )
        
        (var-set next-verification-id (+ request-id u1))
        (ok request-id)
    )
)

;; Update verifier trust score
(define-public (update-verifier-trust-score
    (verifier-id uint)
    (trust-adjustment int)
    (success-rate uint)
    )
    (let (
        (verifier-data (unwrap! (map-get? trusted-verifiers { verifier-id: verifier-id }) ERR_NOT_FOUND))
        (current-trust (get trust-score verifier-data))
        (new-trust (if (> trust-adjustment 0)
                      (+ current-trust (to-uint trust-adjustment))
                      (if (> current-trust (to-uint (- 0 trust-adjustment)))
                          (- current-trust (to-uint (- 0 trust-adjustment)))
                          u0)))
    )
        (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
        (asserts! (<= success-rate u100) ERR_INVALID_INPUT)
        
        (map-set trusted-verifiers
            { verifier-id: verifier-id }
            (merge verifier-data {
                trust-score: new-trust,
                success-rate: success-rate
            })
        )
        
        (ok true)
    )
)

;; Deactivate verifier
(define-public (deactivate-verifier (verifier-id uint))
    (let (
        (verifier-data (unwrap! (map-get? trusted-verifiers { verifier-id: verifier-id }) ERR_NOT_FOUND))
    )
        (asserts! (or (is-eq (get verifier-address verifier-data) tx-sender)
                     (is-eq tx-sender CONTRACT_OWNER)) ERR_UNAUTHORIZED)
        
        (map-set trusted-verifiers
            { verifier-id: verifier-id }
            (merge verifier-data { is-active: false })
        )
        
        (ok true)
    )
)

;; Private Functions

;; Calculate reputation score adjustment
(define-private (calculate-reputation-adjustment (current-score uint) (risk-score uint))
    (if (<= risk-score u20)
        (+ current-score u5)
        (if (<= risk-score u50)
            current-score
            (if (> current-score u10)
                (- current-score u10)
                u0
            )
        )
    )
)

;; Determine risk level based on risk score
(define-private (determine-risk-level (risk-score uint))
    (if (<= risk-score u20)
        "low"
        (if (<= risk-score u50)
            "medium"
            (if (<= risk-score u80)
                "high"
                "critical"
            )
        )
    )
)

;; Read-only Functions

;; Get verifier information
(define-read-only (get-verifier-info (verifier-id uint))
    (map-get? trusted-verifiers { verifier-id: verifier-id })
)

;; Get verification details
(define-read-only (get-verification-details (verification-id uint))
    (map-get? identity-verifications { verification-id: verification-id })
)

;; Get identity claim
(define-read-only (get-identity-claim (subject principal) (claim-type (string-ascii 32)))
    (map-get? identity-claims { subject: subject, claim-type: claim-type })
)

;; Get reputation score
(define-read-only (get-reputation-score (subject principal))
    (map-get? reputation-scores { subject: subject })
)

;; Get compliance check
(define-read-only (get-compliance-check (check-id uint))
    (map-get? compliance-checks { check-id: check-id })
)

;; Get verification request
(define-read-only (get-verification-request (request-id uint))
    (map-get? verification-requests { request-id: request-id })
)

;; Check if verification is valid
(define-read-only (is-verification-valid (verification-id uint))
    (match (map-get? identity-verifications { verification-id: verification-id })
        verification-data (and (is-eq (get verification-status verification-data) "completed")
                             (> (get expiry-date verification-data) burn-block-height))
        false
    )
)

;; Get total verifications performed
(define-read-only (get-total-verifications)
    (var-get total-verifications-performed)
)

;; Get verification fee
(define-read-only (get-verification-fee)
    (var-get verification-fee)
)

;; Check KYC status
(define-read-only (get-kyc-status (subject principal))
    (match (map-get? reputation-scores { subject: subject })
        reputation-data (get kyc-status reputation-data)
        "unverified"
    )
)

;; Get overall risk assessment
(define-read-only (get-risk-assessment (subject principal))
    (match (map-get? reputation-scores { subject: subject })
        reputation-data {
            risk-level: (get risk-level reputation-data),
            overall-score: (get overall-score reputation-data),
            verification-count: (get verification-count reputation-data)
        }
        {
            risk-level: "unknown",
            overall-score: (var-get base-reputation-score),
            verification-count: u0
        }
    )
)

