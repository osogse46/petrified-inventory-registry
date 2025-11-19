;; petrified-inventory-gatepath

;; ========================================
;; CORE CONFIGURATION
;; ========================================
(define-constant CONTRACT_ADMIN tx-sender)

;; ========================================
;; RESPONSE CODES
;; ========================================
(define-constant ERR_RECORD_MISSING (err u401))
(define-constant ERR_DUPLICATE_RECORD (err u402)) 
(define-constant ERR_LABEL_INVALID (err u403))
(define-constant ERR_AMOUNT_INVALID (err u404))
(define-constant ERR_UNAUTHORIZED_CALLER (err u405))
(define-constant ERR_CLASS_INVALID (err u406))
(define-constant ERR_ACTION_BLOCKED (err u407))
(define-constant ERR_PERMISSION_DENIED (err u408))
(define-constant ERR_VERIFICATION_FAILED (err u409))
(define-constant ERR_PRINCIPAL_INVALID (err u410))
(define-constant ERR_MONITOR_ACTIVE (err u411))
(define-constant ERR_MONITOR_INACTIVE (err u412))

;; ========================================
;; STORAGE MAPS
;; ========================================

(define-map ledger-record-registry
  { record-id: uint }
  {
    label: (string-ascii 64),
    proprietor: principal,
    amount: uint,
    genesis-block: uint,
    class: (string-ascii 32),
    notation: (string-ascii 128),
    markers: (list 10 (string-ascii 32))
  }
)

(define-map permission-registry-matrix
  { record-id: uint, requester: principal }
  { 
    granted: bool,
    grantor: principal,
    grant-block: uint
  }
)

(define-map surveillance-state-registry
  { watcher: principal, record-id: uint }
  {
    activation-block: uint,
    recent-update-block: uint
  }
)

;; ========================================
;; GLOBAL STATE
;; ========================================
(define-data-var record-sequence uint u0)



;; ========================================
;; SURVEILLANCE CONTROLS
;; ========================================

(define-public (activate-record-monitoring (record-id uint))
  (let
    (
      (record-data (unwrap! (map-get? ledger-record-registry { record-id: record-id }) ERR_RECORD_MISSING))
    )
    (asserts! (record-exists-check record-id) ERR_RECORD_MISSING)
    (asserts! (is-permitted-requester record-id tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (not (is-monitor-active record-id tx-sender)) ERR_MONITOR_ACTIVE)

    (map-insert surveillance-state-registry
      { watcher: tx-sender, record-id: record-id }
      {
        activation-block: block-height,
        recent-update-block: block-height
      }
    )
    (ok true)
  )
)

(define-public (deactivate-record-monitoring (record-id uint))
  (let
    (
      (record-data (unwrap! (map-get? ledger-record-registry { record-id: record-id }) ERR_RECORD_MISSING))
    )
    (asserts! (record-exists-check record-id) ERR_RECORD_MISSING)
    (asserts! (is-monitor-active record-id tx-sender) ERR_MONITOR_INACTIVE)

    (map-delete surveillance-state-registry { watcher: tx-sender, record-id: record-id })
    (ok true)
  )
)

;; ========================================
;; CRYPTOGRAPHIC OPERATIONS
;; ========================================

(define-public (execute-cryptographic-verification (record-id uint) (verification-code uint) (operation-identifier (string-ascii 32)))
  (let
    (
      (record-data (unwrap! (map-get? ledger-record-registry { record-id: record-id }) ERR_RECORD_MISSING))
      (permission-data (unwrap! (map-get? permission-registry-matrix { record-id: record-id, requester: tx-sender }) ERR_PERMISSION_DENIED))
      (hash-result (+ record-id block-height (get amount record-data)))
    )
    (asserts! (record-exists-check record-id) ERR_RECORD_MISSING)
    (asserts! (is-permitted-requester record-id tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (> (len operation-identifier) u0) ERR_LABEL_INVALID)
    (asserts! (< (len operation-identifier) u33) ERR_LABEL_INVALID)
    (asserts! (> verification-code u0) ERR_VERIFICATION_FAILED)

    (asserts! (is-eq (mod hash-result u1000) (mod verification-code u1000)) ERR_VERIFICATION_FAILED)

    (map-set permission-registry-matrix
      { record-id: record-id, requester: tx-sender }
      (merge permission-data { grant-block: block-height })
    )

    (ok hash-result)
  )
)

(define-public (register-interaction-event (record-id uint) (event-class (string-ascii 32)) (event-details (string-ascii 96)))
  (let
    (
      (record-data (unwrap! (map-get? ledger-record-registry { record-id: record-id }) ERR_RECORD_MISSING))
    )
    (asserts! (record-exists-check record-id) ERR_RECORD_MISSING)
    (asserts! (is-permitted-requester record-id tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (> (len event-class) u0) ERR_LABEL_INVALID)
    (asserts! (< (len event-class) u33) ERR_LABEL_INVALID)
    (asserts! (> (len event-details) u0) ERR_LABEL_INVALID)
    (asserts! (< (len event-details) u97) ERR_LABEL_INVALID)

    (map-set permission-registry-matrix
      { record-id: record-id, requester: tx-sender }
      { 
        granted: true,
        grantor: tx-sender,
        grant-block: block-height
      }
    )

    (ok block-height)
  )
)

;; ========================================
;; PROPRIETORSHIP TRANSFER
;; ========================================

(define-public (reassign-record-proprietor (record-id uint) (successor-proprietor principal))
  (let
    (
      (record-data (unwrap! (map-get? ledger-record-registry { record-id: record-id }) ERR_RECORD_MISSING))
    )
    (asserts! (record-exists-check record-id) ERR_RECORD_MISSING)
    (asserts! (validate-proprietor record-id tx-sender) ERR_UNAUTHORIZED_CALLER)
    (asserts! (not (is-eq successor-proprietor tx-sender)) ERR_VERIFICATION_FAILED)
    (asserts! (validate-principal-address successor-proprietor) ERR_PRINCIPAL_INVALID)

    (map-set ledger-record-registry
      { record-id: record-id }
      (merge record-data { proprietor: successor-proprietor })
    )

    (map-set permission-registry-matrix
      { record-id: record-id, requester: successor-proprietor }
      {
        granted: true,
        grantor: tx-sender,
        grant-block: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; CONSISTENCY VERIFICATION
;; ========================================

(define-public (verify-record-consistency (record-id uint))
  (let
    (
      (record-data (unwrap! (map-get? ledger-record-registry { record-id: record-id }) ERR_RECORD_MISSING))
      (proprietor-permission (map-get? permission-registry-matrix { record-id: record-id, requester: (get proprietor record-data) }))
    )
    (asserts! (record-exists-check record-id) ERR_RECORD_MISSING)
    (asserts! (validate-proprietor record-id tx-sender) ERR_UNAUTHORIZED_CALLER)

    (asserts! (is-some proprietor-permission) ERR_PERMISSION_DENIED)
    (asserts! (and (> (len (get label record-data)) u0) (< (len (get label record-data)) u65)) ERR_LABEL_INVALID)
    (asserts! (and (> (get amount record-data) u0) (< (get amount record-data) u1000000000)) ERR_AMOUNT_INVALID)
    (asserts! (and (> (len (get class record-data)) u0) (< (len (get class record-data)) u33)) ERR_CLASS_INVALID)
    (asserts! (and (> (len (get notation record-data)) u0) (< (len (get notation record-data)) u129)) ERR_LABEL_INVALID)
    (asserts! (validate-marker-collection (get markers record-data)) ERR_LABEL_INVALID)

    (ok true)
  )
)

;; ========================================
;; ADMINISTRATIVE INTERVENTION
;; ========================================

(define-public (admin-proprietor-reassignment (record-id uint) (successor-proprietor principal) (rationale (string-ascii 64)))
  (let
    (
      (record-data (unwrap! (map-get? ledger-record-registry { record-id: record-id }) ERR_RECORD_MISSING))
    )
    (asserts! (is-eq tx-sender CONTRACT_ADMIN) ERR_UNAUTHORIZED_CALLER)
    (asserts! (record-exists-check record-id) ERR_RECORD_MISSING)
    (asserts! (validate-principal-address successor-proprietor) ERR_PRINCIPAL_INVALID)
    (asserts! (> (len rationale) u0) ERR_LABEL_INVALID)
    (asserts! (< (len rationale) u65) ERR_LABEL_INVALID)
    (asserts! (not (is-eq successor-proprietor (get proprietor record-data))) ERR_VERIFICATION_FAILED)

    (map-set ledger-record-registry
      { record-id: record-id }
      (merge record-data { proprietor: successor-proprietor })
    )

    (map-set permission-registry-matrix
      { record-id: record-id, requester: successor-proprietor }
      {
        granted: true,
        grantor: CONTRACT_ADMIN,
        grant-block: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; READ-ONLY QUERY FUNCTIONS
;; ========================================

(define-read-only (fetch-monitoring-state (record-id uint))
  (ok (is-monitor-active record-id tx-sender))
)

(define-read-only (fetch-permission-state (record-id uint) (requester principal))
  (ok (is-permitted-requester record-id requester))
)

;; ========================================
;; HELPER VALIDATION FUNCTIONS
;; ========================================

(define-private (record-exists-check (record-id uint))
  (is-some (map-get? ledger-record-registry { record-id: record-id }))
)

(define-private (validate-proprietor (record-id uint) (invoker principal))
  (match (map-get? ledger-record-registry { record-id: record-id })
    record-data (is-eq (get proprietor record-data) invoker)
    false
  )
)

(define-private (validate-principal-address (invoker principal))
  (not (is-eq invoker 'ST000000000000000000002AMW42H))
)

(define-private (is-permitted-requester (record-id uint) (requester principal))
  (match (map-get? permission-registry-matrix { record-id: record-id, requester: requester })
    permission-data (get granted permission-data)
    false
  )
)

(define-private (is-monitor-active (record-id uint) (watcher principal))
  (is-some (map-get? surveillance-state-registry { watcher: watcher, record-id: record-id }))
)

;; ========================================
;; MARKER VALIDATION UTILITIES
;; ========================================

(define-private (validate-individual-marker (marker (string-ascii 32)))
  (and 
    (> (len marker) u0)
    (< (len marker) u33)
  )
)

(define-private (validate-marker-collection (markers (list 10 (string-ascii 32))))
  (and
    (> (len markers) u0)
    (<= (len markers) u10)
    (is-eq (len (filter validate-individual-marker markers)) (len markers))
  )
)

;; ========================================
;; RECORD GENERATION
;; ========================================

(define-public (generate-ledger-record (label (string-ascii 64)) (amount uint) (class (string-ascii 32)) 
                                      (notation (string-ascii 128)) (markers (list 10 (string-ascii 32))))
  (let
    (
      (next-record-id (+ (var-get record-sequence) u1))
    )
    (asserts! (> (len label) u0) ERR_LABEL_INVALID)
    (asserts! (< (len label) u65) ERR_LABEL_INVALID)
    (asserts! (> amount u0) ERR_AMOUNT_INVALID)
    (asserts! (< amount u1000000000) ERR_AMOUNT_INVALID)
    (asserts! (> (len class) u0) ERR_CLASS_INVALID)
    (asserts! (< (len class) u33) ERR_CLASS_INVALID)
    (asserts! (> (len notation) u0) ERR_LABEL_INVALID)
    (asserts! (< (len notation) u129) ERR_LABEL_INVALID)
    (asserts! (validate-marker-collection markers) ERR_LABEL_INVALID)

    (map-insert ledger-record-registry
      { record-id: next-record-id }
      {
        label: label,
        proprietor: tx-sender,
        amount: amount,
        genesis-block: block-height,
        class: class,
        notation: notation,
        markers: markers
      }
    )

    (map-insert permission-registry-matrix
      { record-id: next-record-id, requester: tx-sender }
      { 
        granted: true,
        grantor: tx-sender,
        grant-block: block-height
      }
    )
    (var-set record-sequence next-record-id)
    (ok next-record-id)
  )
)

;; ========================================
;; PERMISSION ADMINISTRATION
;; ========================================

(define-public (grant-requester-permission (record-id uint) (requester principal))
  (let
    (
      (record-data (unwrap! (map-get? ledger-record-registry { record-id: record-id }) ERR_RECORD_MISSING))
    )
    (asserts! (record-exists-check record-id) ERR_RECORD_MISSING)
    (asserts! (validate-proprietor record-id tx-sender) ERR_UNAUTHORIZED_CALLER)
    (asserts! (not (is-eq requester tx-sender)) ERR_VERIFICATION_FAILED)

    (map-set permission-registry-matrix
      { record-id: record-id, requester: requester }
      { 
        granted: true,
        grantor: tx-sender,
        grant-block: block-height
      }
    )
    (ok true)
  )
)

(define-public (revoke-requester-permission (record-id uint) (requester principal))
  (let
    (
      (record-data (unwrap! (map-get? ledger-record-registry { record-id: record-id }) ERR_RECORD_MISSING))
      (permission-data (unwrap! (map-get? permission-registry-matrix { record-id: record-id, requester: requester }) ERR_UNAUTHORIZED_CALLER))
    )
    (asserts! (record-exists-check record-id) ERR_RECORD_MISSING)
    (asserts! (validate-proprietor record-id tx-sender) ERR_UNAUTHORIZED_CALLER)
    (asserts! (not (is-eq requester tx-sender)) ERR_VERIFICATION_FAILED)

    (map-delete permission-registry-matrix { record-id: record-id, requester: requester })
    (if (is-monitor-active record-id requester)
      (map-delete surveillance-state-registry { watcher: requester, record-id: record-id })
      true
    )
    (ok true)
  )
)

;; ========================================
;; RECORD MODIFICATION
;; ========================================

(define-public (modify-record-attributes (record-id uint) (updated-label (string-ascii 64)) (updated-amount uint) 
                                           (updated-class (string-ascii 32)) (updated-notation (string-ascii 128)) 
                                           (updated-markers (list 10 (string-ascii 32))))
  (let
    (
      (record-data (unwrap! (map-get? ledger-record-registry { record-id: record-id }) ERR_RECORD_MISSING))
    )
    (asserts! (record-exists-check record-id) ERR_RECORD_MISSING)
    (asserts! (is-eq (get proprietor record-data) tx-sender) ERR_UNAUTHORIZED_CALLER)
    (asserts! (> (len updated-label) u0) ERR_LABEL_INVALID)
    (asserts! (< (len updated-label) u65) ERR_LABEL_INVALID)
    (asserts! (> updated-amount u0) ERR_AMOUNT_INVALID)
    (asserts! (< updated-amount u1000000000) ERR_AMOUNT_INVALID)
    (asserts! (> (len updated-class) u0) ERR_CLASS_INVALID)
    (asserts! (< (len updated-class) u33) ERR_CLASS_INVALID)
    (asserts! (> (len updated-notation) u0) ERR_LABEL_INVALID)
    (asserts! (< (len updated-notation) u129) ERR_LABEL_INVALID)
    (asserts! (validate-marker-collection updated-markers) ERR_LABEL_INVALID)

    (map-set ledger-record-registry
      { record-id: record-id }
      (merge record-data { 
        label: updated-label, 
        amount: updated-amount, 
        class: updated-class, 
        notation: updated-notation, 
        markers: updated-markers 
      })
    )
    (ok true)
  )
)

;; ========================================
;; RECORD REMOVAL
;; ========================================

(define-public (purge-ledger-record (record-id uint))
  (let
    (
      (record-data (unwrap! (map-get? ledger-record-registry { record-id: record-id }) ERR_RECORD_MISSING))
    )
    (asserts! (record-exists-check record-id) ERR_RECORD_MISSING)
    (asserts! (is-eq (get proprietor record-data) tx-sender) ERR_UNAUTHORIZED_CALLER)

    (map-delete ledger-record-registry { record-id: record-id })
    (ok true)
  )
)

;; ========================================
;; MASS PERMISSION RESET
;; ========================================

(define-public (reset-all-permissions (record-id uint))
  (let
    (
      (record-data (unwrap! (map-get? ledger-record-registry { record-id: record-id }) ERR_RECORD_MISSING))
    )
    (asserts! (record-exists-check record-id) ERR_RECORD_MISSING)
    (asserts! (validate-proprietor record-id tx-sender) ERR_UNAUTHORIZED_CALLER)

    (map-set permission-registry-matrix
      { record-id: record-id, requester: tx-sender }
      { 
        granted: true,
        grantor: tx-sender,
        grant-block: block-height
      }
    )
    (ok true)
  )
)

