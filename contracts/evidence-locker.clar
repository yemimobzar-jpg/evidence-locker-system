;; Evidence Locker System
;; A blockchain-secured evidence management system with tamper-proof storage and access control

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-found (err u101))
(define-constant err-unauthorized (err u102))
(define-constant err-invalid-evidence (err u103))
(define-constant err-already-exists (err u104))
(define-constant err-invalid-status (err u105))
(define-constant err-transfer-failed (err u106))
(define-constant err-access-denied (err u107))
(define-constant err-invalid-role (err u108))
(define-constant err-case-sealed (err u109))
(define-constant err-integrity-check-failed (err u110))

;; Evidence status types
(define-constant status-collected u1)
(define-constant status-in-storage u2)
(define-constant status-in-analysis u3)
(define-constant status-returned u4)
(define-constant status-destroyed u5)

;; Access roles
(define-constant role-officer u1)
(define-constant role-detective u2)
(define-constant role-forensics u3)
(define-constant role-supervisor u4)
(define-constant role-admin u5)

;; Case status types
(define-constant case-status-active u1)
(define-constant case-status-archived u2)
(define-constant case-status-closed u3)
(define-constant case-status-sealed u4)

;; Data Variables
(define-data-var evidence-count uint u0)
(define-data-var case-count uint u0)
(define-data-var transfer-count uint u0)
(define-data-var access-log-count uint u0)

;; Data Maps

;; Evidence records with comprehensive metadata
(define-map evidence-records
  { evidence-id: uint }
  {
    case-number: (string-ascii 50),
    evidence-type: (string-ascii 30),
    description: (string-utf8 500),
    collection-location: (string-utf8 200),
    collection-timestamp: uint,
    collected-by: principal,
    current-custodian: principal,
    status: uint,
    hash-value: (buff 32),
    integrity-verified: bool,
    last-verification: uint,
    sealed: bool
  }
)

;; User roles and permissions
(define-map user-roles
  { user: principal }
  {
    role: uint,
    badge-number: (string-ascii 20),
    department: (string-ascii 50),
    authorized: bool,
    authorization-date: uint
  }
)

;; Evidence access permissions
(define-map access-permissions
  { evidence-id: uint, user: principal }
  {
    granted: bool,
    granted-by: principal,
    grant-timestamp: uint,
    expiration: uint,
    access-level: uint
  }
)

;; Chain of custody tracking
(define-map custody-chain
  { transfer-id: uint }
  {
    evidence-id: uint,
    from-custodian: principal,
    to-custodian: principal,
    transfer-timestamp: uint,
    transfer-location: (string-utf8 200),
    reason: (string-utf8 300),
    approved-by: principal
  }
)

;; Access audit log
(define-map access-logs
  { log-id: uint }
  {
    evidence-id: uint,
    accessed-by: principal,
    access-timestamp: uint,
    access-type: (string-ascii 20),
    success: bool,
    notes: (string-utf8 300)
  }
)

;; Case records
(define-map case-records
  { case-number: (string-ascii 50) }
  {
    case-id: uint,
    lead-investigator: principal,
    opened-date: uint,
    case-status: uint,
    jurisdiction: (string-ascii 50),
    case-type: (string-ascii 30),
    sealed: bool
  }
)

;; Evidence to case mapping
(define-map evidence-case-link
  { evidence-id: uint }
  { case-number: (string-ascii 50) }
)

;; Evidence integrity history
(define-map integrity-checks
  { evidence-id: uint, check-number: uint }
  {
    checked-by: principal,
    check-timestamp: uint,
    hash-matched: bool,
    provided-hash: (buff 32),
    notes: (string-utf8 200)
  }
)

;; Evidence check counter
(define-map evidence-check-count
  { evidence-id: uint }
  { count: uint }
)

;; Read-only functions

(define-read-only (get-evidence-details (evidence-id uint))
  (map-get? evidence-records { evidence-id: evidence-id })
)

(define-read-only (get-user-role (user principal))
  (map-get? user-roles { user: user })
)

(define-read-only (get-access-permission (evidence-id uint) (user principal))
  (map-get? access-permissions { evidence-id: evidence-id, user: user })
)

(define-read-only (get-custody-transfer (transfer-id uint))
  (map-get? custody-chain { transfer-id: transfer-id })
)

(define-read-only (get-access-log (log-id uint))
  (map-get? access-logs { log-id: log-id })
)

(define-read-only (get-case-details (case-number (string-ascii 50)))
  (map-get? case-records { case-number: case-number })
)

(define-read-only (get-evidence-case (evidence-id uint))
  (map-get? evidence-case-link { evidence-id: evidence-id })
)

(define-read-only (get-evidence-count)
  (ok (var-get evidence-count))
)

(define-read-only (get-case-count)
  (ok (var-get case-count))
)

(define-read-only (get-transfer-count)
  (ok (var-get transfer-count))
)

(define-read-only (get-access-log-count)
  (ok (var-get access-log-count))
)

(define-read-only (get-integrity-check (evidence-id uint) (check-number uint))
  (map-get? integrity-checks { evidence-id: evidence-id, check-number: check-number })
)

(define-read-only (get-total-integrity-checks (evidence-id uint))
  (default-to { count: u0 } (map-get? evidence-check-count { evidence-id: evidence-id }))
)

;; Authorization helper functions

(define-private (is-contract-owner)
  (is-eq tx-sender contract-owner)
)

(define-private (has-role (user principal) (required-role uint))
  (match (map-get? user-roles { user: user })
    user-data (and 
      (>= (get role user-data) required-role)
      (get authorized user-data)
    )
    false
  )
)

(define-private (has-evidence-access (evidence-id uint) (user principal))
  (match (map-get? access-permissions { evidence-id: evidence-id, user: user })
    permission (and
      (get granted permission)
      (or 
        (is-eq (get expiration permission) u0)
        (< stacks-block-height (get expiration permission))
      )
    )
    false
  )
)

(define-private (is-evidence-custodian (evidence-id uint) (user principal))
  (match (map-get? evidence-records { evidence-id: evidence-id })
    evidence (is-eq (get current-custodian evidence) user)
    false
  )
)

;; Public functions

;; Initialize a new case
(define-public (register-case 
  (case-number (string-ascii 50))
  (lead-investigator principal)
  (jurisdiction (string-ascii 50))
  (case-type (string-ascii 30))
)
  (begin
    (asserts! (is-contract-owner) err-owner-only)
    (asserts! (is-none (map-get? case-records { case-number: case-number })) err-already-exists)
    
    (let ((new-case-id (+ (var-get case-count) u1)))
      (map-set case-records
        { case-number: case-number }
        {
          case-id: new-case-id,
          lead-investigator: lead-investigator,
          opened-date: stacks-block-height,
          case-status: case-status-active,
          jurisdiction: jurisdiction,
          case-type: case-type,
          sealed: false
        }
      )
      (var-set case-count new-case-id)
      (ok new-case-id)
    )
  )
)

;; Authorize a user with specific role
(define-public (authorize-user
  (user principal)
  (role uint)
  (badge-number (string-ascii 20))
  (department (string-ascii 50))
)
  (begin
    (asserts! (is-contract-owner) err-owner-only)
    (asserts! (<= role role-admin) err-invalid-role)
    
    (ok (map-set user-roles
      { user: user }
      {
        role: role,
        badge-number: badge-number,
        department: department,
        authorized: true,
        authorization-date: stacks-block-height
      }
    ))
  )
)

;; Revoke user authorization
(define-public (revoke-user-authorization (user principal))
  (begin
    (asserts! (is-contract-owner) err-owner-only)
    
    (match (map-get? user-roles { user: user })
      user-data (ok (map-set user-roles
        { user: user }
        (merge user-data { authorized: false })
      ))
      err-not-found
    )
  )
)

;; Submit new evidence
(define-public (submit-evidence
  (case-number (string-ascii 50))
  (evidence-type (string-ascii 30))
  (description (string-utf8 500))
  (collection-location (string-utf8 200))
  (hash-value (buff 32))
)
  (begin
    (asserts! (has-role tx-sender role-officer) err-unauthorized)
    (asserts! (is-some (map-get? case-records { case-number: case-number })) err-not-found)
    
    (let ((new-evidence-id (+ (var-get evidence-count) u1)))
      (map-set evidence-records
        { evidence-id: new-evidence-id }
        {
          case-number: case-number,
          evidence-type: evidence-type,
          description: description,
          collection-location: collection-location,
          collection-timestamp: stacks-block-height,
          collected-by: tx-sender,
          current-custodian: tx-sender,
          status: status-collected,
          hash-value: hash-value,
          integrity-verified: true,
          last-verification: stacks-block-height,
          sealed: false
        }
      )
      
      (map-set evidence-case-link
        { evidence-id: new-evidence-id }
        { case-number: case-number }
      )
      
      (map-set evidence-check-count
        { evidence-id: new-evidence-id }
        { count: u0 }
      )
      
      (var-set evidence-count new-evidence-id)
      (unwrap-panic (log-access new-evidence-id "submission" true u"Evidence submitted to system"))
      (ok new-evidence-id)
    )
  )
)

;; Grant access permission to evidence
(define-public (grant-access
  (evidence-id uint)
  (user principal)
  (expiration uint)
  (access-level uint)
)
  (begin
    (asserts! (or
      (is-evidence-custodian evidence-id tx-sender)
      (has-role tx-sender role-supervisor)
    ) err-unauthorized)
    (asserts! (is-some (map-get? evidence-records { evidence-id: evidence-id })) err-not-found)
    (asserts! (has-role user role-officer) err-invalid-role)
    
    (ok (map-set access-permissions
      { evidence-id: evidence-id, user: user }
      {
        granted: true,
        granted-by: tx-sender,
        grant-timestamp: stacks-block-height,
        expiration: expiration,
        access-level: access-level
      }
    ))
  )
)

;; Revoke access permission
(define-public (revoke-access (evidence-id uint) (user principal))
  (begin
    (asserts! (or
      (is-evidence-custodian evidence-id tx-sender)
      (has-role tx-sender role-supervisor)
    ) err-unauthorized)
    
    (match (map-get? access-permissions { evidence-id: evidence-id, user: user })
      permission (ok (map-set access-permissions
        { evidence-id: evidence-id, user: user }
        (merge permission { granted: false })
      ))
      err-not-found
    )
  )
)

;; Transfer custody of evidence
(define-public (transfer-custody
  (evidence-id uint)
  (new-custodian principal)
  (transfer-location (string-utf8 200))
  (reason (string-utf8 300))
)
  (begin
    (asserts! (is-evidence-custodian evidence-id tx-sender) err-unauthorized)
    (asserts! (has-role new-custodian role-officer) err-invalid-role)
    
    (match (map-get? evidence-records { evidence-id: evidence-id })
      evidence (begin
        (asserts! (not (get sealed evidence)) err-case-sealed)
        
        (let ((new-transfer-id (+ (var-get transfer-count) u1)))
          (map-set custody-chain
            { transfer-id: new-transfer-id }
            {
              evidence-id: evidence-id,
              from-custodian: tx-sender,
              to-custodian: new-custodian,
              transfer-timestamp: stacks-block-height,
              transfer-location: transfer-location,
              reason: reason,
              approved-by: tx-sender
            }
          )
          
          (map-set evidence-records
            { evidence-id: evidence-id }
            (merge evidence { current-custodian: new-custodian })
          )
          
          (var-set transfer-count new-transfer-id)
          (unwrap-panic (log-access evidence-id "transfer" true reason))
          (ok new-transfer-id)
        )
      )
      err-not-found
    )
  )
)

;; Update evidence status
(define-public (update-evidence-status (evidence-id uint) (new-status uint))
  (begin
    (asserts! (is-evidence-custodian evidence-id tx-sender) err-unauthorized)
    (asserts! (<= new-status status-destroyed) err-invalid-status)
    
    (match (map-get? evidence-records { evidence-id: evidence-id })
      evidence (begin
        (asserts! (not (get sealed evidence)) err-case-sealed)
        (ok (map-set evidence-records
          { evidence-id: evidence-id }
          (merge evidence { status: new-status })
        ))
      )
      err-not-found
    )
  )
)

;; Verify evidence integrity
(define-public (verify-integrity (evidence-id uint) (provided-hash (buff 32)) (notes (string-utf8 200)))
  (begin
    (asserts! (or
      (has-evidence-access evidence-id tx-sender)
      (is-evidence-custodian evidence-id tx-sender)
      (has-role tx-sender role-forensics)
    ) err-unauthorized)
    
    (match (map-get? evidence-records { evidence-id: evidence-id })
      evidence (let
        (
          (hash-matched (is-eq (get hash-value evidence) provided-hash))
          (check-count-data (get-total-integrity-checks evidence-id))
          (new-check-number (+ (get count check-count-data) u1))
        )
        (begin
          (map-set integrity-checks
            { evidence-id: evidence-id, check-number: new-check-number }
            {
              checked-by: tx-sender,
              check-timestamp: stacks-block-height,
              hash-matched: hash-matched,
              provided-hash: provided-hash,
              notes: notes
            }
          )
          
          (map-set evidence-check-count
            { evidence-id: evidence-id }
            { count: new-check-number }
          )
          
          (map-set evidence-records
            { evidence-id: evidence-id }
            (merge evidence {
              integrity-verified: hash-matched,
              last-verification: stacks-block-height
            })
          )
          
          (unwrap-panic (log-access evidence-id "integrity-check" hash-matched notes))
          (if hash-matched
            (ok true)
            err-integrity-check-failed
          )
        )
      )
      err-not-found
    )
  )
)

;; Update case status
(define-public (update-case-status (case-number (string-ascii 50)) (new-status uint))
  (begin
    (asserts! (has-role tx-sender role-detective) err-unauthorized)
    (asserts! (<= new-status case-status-sealed) err-invalid-status)
    
    (match (map-get? case-records { case-number: case-number })
      case-data (ok (map-set case-records
        { case-number: case-number }
        (merge case-data { case-status: new-status })
      ))
      err-not-found
    )
  )
)

;; Seal evidence (prevent further modifications)
(define-public (seal-evidence (evidence-id uint))
  (begin
    (asserts! (has-role tx-sender role-supervisor) err-unauthorized)
    
    (match (map-get? evidence-records { evidence-id: evidence-id })
      evidence (begin
        (ok (map-set evidence-records
          { evidence-id: evidence-id }
          (merge evidence { sealed: true })
        ))
      )
      err-not-found
    )
  )
)

;; Seal case (prevent modifications to all associated evidence)
(define-public (seal-case (case-number (string-ascii 50)))
  (begin
    (asserts! (has-role tx-sender role-supervisor) err-unauthorized)
    
    (match (map-get? case-records { case-number: case-number })
      case-data (ok (map-set case-records
        { case-number: case-number }
        (merge case-data { sealed: true })
      ))
      err-not-found
    )
  )
)

;; Private helper to log access attempts
(define-private (log-access
  (evidence-id uint)
  (access-type (string-ascii 20))
  (success bool)
  (notes (string-utf8 300))
)
  (let ((new-log-id (+ (var-get access-log-count) u1)))
    (map-set access-logs
      { log-id: new-log-id }
      {
        evidence-id: evidence-id,
        accessed-by: tx-sender,
        access-timestamp: stacks-block-height,
        access-type: access-type,
        success: success,
        notes: notes
      }
    )
    (var-set access-log-count new-log-id)
    (ok new-log-id)
  )
)


