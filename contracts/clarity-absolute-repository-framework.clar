;; absolute-repository-framework - Persistent record tracking framework

;; ========================================
;; ERROR CODE DEFINITIONS
;; ========================================
(define-constant ERR_RECORD_NOT_FOUND (err u401))
(define-constant ERR_RECORD_EXISTS (err u402)) 
(define-constant ERR_NAME_VALIDATION (err u403))
(define-constant ERR_VALUE_RANGE (err u404))
(define-constant ERR_CALLER_MISMATCH (err u405))
(define-constant ERR_REGION_VALIDATION (err u406))
(define-constant ERR_OPERATION_BLOCKED (err u407))
(define-constant ERR_ACCESS_REJECTED (err u408))
(define-constant ERR_VALIDATION_ERROR (err u409))
(define-constant ERR_INVALID_PRINCIPAL (err u410))
(define-constant ERR_WATCHER_EXISTS (err u411))
(define-constant ERR_WATCHER_MISSING (err u412))

;; ========================================
;; CONTRACT ADMINISTRATOR
;; ========================================
(define-constant DEPLOYMENT_AUTHORITY tx-sender)

;; ========================================
;; STATE TRACKERS
;; ========================================
(define-data-var record-index-counter uint u0)

;; ========================================
;; DATA STORAGE MAPS
;; ========================================

(define-map entry-vault
  { entry-id: uint }
  {
    descriptor: (string-ascii 64),
    owner: principal,
    quantity: uint,
    creation-block: uint,
    territory-tag: (string-ascii 32),
    description: (string-ascii 128),
    metadata-tags: (list 10 (string-ascii 32))
  }
)

(define-map access-registry
  { entry-id: uint, accessor: principal }
  { 
    authorized: bool,
    authorizer: principal,
    authorization-block: uint
  }
)

(define-map observer-tracking
  { observer: principal, entry-id: uint }
  {
    observation-start: uint,
    observation-latest: uint
  }
)

;; ========================================
;; RECORD REMOVAL FUNCTION
;; ========================================

(define-public (remove-entry-record (entry-id uint))
  (let
    (
      (entry-record (unwrap! (map-get? entry-vault { entry-id: entry-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (entry-exists? entry-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get owner entry-record) tx-sender) ERR_CALLER_MISMATCH)

    (map-delete entry-vault { entry-id: entry-id })
    (ok true)
  )
)

;; ========================================
;; PERMISSION MANAGEMENT FUNCTIONS
;; ========================================

(define-public (authorize-accessor (entry-id uint) (accessor principal))
  (let
    (
      (entry-record (unwrap! (map-get? entry-vault { entry-id: entry-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (entry-exists? entry-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-owner? entry-id tx-sender) ERR_CALLER_MISMATCH)
    (asserts! (not (is-eq accessor tx-sender)) ERR_VALIDATION_ERROR)

    (map-set access-registry
      { entry-id: entry-id, accessor: accessor }
      { 
        authorized: true,
        authorizer: tx-sender,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

(define-public (revoke-accessor (entry-id uint) (accessor principal))
  (let
    (
      (entry-record (unwrap! (map-get? entry-vault { entry-id: entry-id }) ERR_RECORD_NOT_FOUND))
      (access-record (unwrap! (map-get? access-registry { entry-id: entry-id, accessor: accessor }) ERR_CALLER_MISMATCH))
    )
    (asserts! (entry-exists? entry-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-owner? entry-id tx-sender) ERR_CALLER_MISMATCH)
    (asserts! (not (is-eq accessor tx-sender)) ERR_VALIDATION_ERROR)

    (map-delete access-registry { entry-id: entry-id, accessor: accessor })
    (if (observer-is-active? entry-id accessor)
      (map-delete observer-tracking { observer: accessor, entry-id: entry-id })
      true
    )
    (ok true)
  )
)

;; ========================================
;; MONITORING CONTROL FUNCTIONS
;; ========================================

(define-public (enable-observation (entry-id uint))
  (let
    (
      (entry-record (unwrap! (map-get? entry-vault { entry-id: entry-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (entry-exists? entry-id) ERR_RECORD_NOT_FOUND)
    (asserts! (has-access-rights? entry-id tx-sender) ERR_ACCESS_REJECTED)
    (asserts! (not (observer-is-active? entry-id tx-sender)) ERR_WATCHER_EXISTS)

    (map-insert observer-tracking
      { observer: tx-sender, entry-id: entry-id }
      {
        observation-start: block-height,
        observation-latest: block-height
      }
    )
    (ok true)
  )
)

(define-public (disable-observation (entry-id uint))
  (let
    (
      (entry-record (unwrap! (map-get? entry-vault { entry-id: entry-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (entry-exists? entry-id) ERR_RECORD_NOT_FOUND)
    (asserts! (observer-is-active? entry-id tx-sender) ERR_WATCHER_MISSING)

    (map-delete observer-tracking { observer: tx-sender, entry-id: entry-id })
    (ok true)
  )
)

;; ========================================
;; ADVANCED VERIFICATION FUNCTIONS
;; ========================================

(define-public (perform-validation-check (entry-id uint) (validation-key uint) (operation-label (string-ascii 32)))
  (let
    (
      (entry-record (unwrap! (map-get? entry-vault { entry-id: entry-id }) ERR_RECORD_NOT_FOUND))
      (access-record (unwrap! (map-get? access-registry { entry-id: entry-id, accessor: tx-sender }) ERR_ACCESS_REJECTED))
      (computed-hash (+ entry-id block-height (get quantity entry-record)))
    )
    (asserts! (entry-exists? entry-id) ERR_RECORD_NOT_FOUND)
    (asserts! (has-access-rights? entry-id tx-sender) ERR_ACCESS_REJECTED)
    (asserts! (> (len operation-label) u0) ERR_NAME_VALIDATION)
    (asserts! (< (len operation-label) u33) ERR_NAME_VALIDATION)
    (asserts! (> validation-key u0) ERR_VALIDATION_ERROR)

    (asserts! (is-eq (mod computed-hash u1000) (mod validation-key u1000)) ERR_VALIDATION_ERROR)

    (map-set access-registry
      { entry-id: entry-id, accessor: tx-sender }
      (merge access-record { authorization-block: block-height })
    )

    (ok computed-hash)
  )
)

(define-public (create-audit-entry (entry-id uint) (interaction-type (string-ascii 32)) (notation (string-ascii 96)))
  (let
    (
      (entry-record (unwrap! (map-get? entry-vault { entry-id: entry-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (entry-exists? entry-id) ERR_RECORD_NOT_FOUND)
    (asserts! (has-access-rights? entry-id tx-sender) ERR_ACCESS_REJECTED)
    (asserts! (> (len interaction-type) u0) ERR_NAME_VALIDATION)
    (asserts! (< (len interaction-type) u33) ERR_NAME_VALIDATION)
    (asserts! (> (len notation) u0) ERR_NAME_VALIDATION)
    (asserts! (< (len notation) u97) ERR_NAME_VALIDATION)

    (map-set access-registry
      { entry-id: entry-id, accessor: tx-sender }
      { 
        authorized: true,
        authorizer: tx-sender,
        authorization-block: block-height
      }
    )

    (ok block-height)
  )
)

;; ========================================
;; INTEGRITY VERIFICATION FUNCTION
;; ========================================

(define-public (validate-entry-integrity (entry-id uint))
  (let
    (
      (entry-record (unwrap! (map-get? entry-vault { entry-id: entry-id }) ERR_RECORD_NOT_FOUND))
      (owner-access (map-get? access-registry { entry-id: entry-id, accessor: (get owner entry-record) }))
    )
    (asserts! (entry-exists? entry-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-owner? entry-id tx-sender) ERR_CALLER_MISMATCH)

    (asserts! (is-some owner-access) ERR_ACCESS_REJECTED)
    (asserts! (and (> (len (get descriptor entry-record)) u0) (< (len (get descriptor entry-record)) u65)) ERR_NAME_VALIDATION)
    (asserts! (and (> (get quantity entry-record) u0) (< (get quantity entry-record) u1000000000)) ERR_VALUE_RANGE)
    (asserts! (and (> (len (get territory-tag entry-record)) u0) (< (len (get territory-tag entry-record)) u33)) ERR_REGION_VALIDATION)
    (asserts! (and (> (len (get description entry-record)) u0) (< (len (get description entry-record)) u129)) ERR_NAME_VALIDATION)
    (asserts! (validate-tag-collection (get metadata-tags entry-record)) ERR_NAME_VALIDATION)

    (ok true)
  )
)

;; ========================================
;; MASS PERMISSION REVOCATION FUNCTION
;; ========================================

(define-public (reset-all-authorizations (entry-id uint))
  (let
    (
      (entry-record (unwrap! (map-get? entry-vault { entry-id: entry-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (entry-exists? entry-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-owner? entry-id tx-sender) ERR_CALLER_MISMATCH)

    (map-set access-registry
      { entry-id: entry-id, accessor: tx-sender }
      { 
        authorized: true,
        authorizer: tx-sender,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)


;; ========================================
;; READ-ONLY QUERY FUNCTIONS
;; ========================================

(define-read-only (check-observer-status (entry-id uint))
  (ok (observer-is-active? entry-id tx-sender))
)

(define-read-only (check-access-status (entry-id uint) (accessor principal))
  (ok (has-access-rights? entry-id accessor))
)

;; ========================================
;; VALIDATION HELPER FUNCTIONS
;; ========================================

(define-private (entry-exists? (entry-id uint))
  (is-some (map-get? entry-vault { entry-id: entry-id }))
)

(define-private (is-owner? (entry-id uint) (caller-principal principal))
  (match (map-get? entry-vault { entry-id: entry-id })
    entry-record (is-eq (get owner entry-record) caller-principal)
    false
  )
)

(define-private (valid-principal? (caller-principal principal))
  (not (is-eq caller-principal 'ST000000000000000000002AMW42H))
)

(define-private (has-access-rights? (entry-id uint) (accessor principal))
  (match (map-get? access-registry { entry-id: entry-id, accessor: accessor })
    access-record (get authorized access-record)
    false
  )
)

(define-private (observer-is-active? (entry-id uint) (observer principal))
  (is-some (map-get? observer-tracking { observer: observer, entry-id: entry-id }))
)

;; ========================================
;; ATTRIBUTE VALIDATION LOGIC
;; ========================================

(define-private (validate-single-tag (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

(define-private (validate-tag-collection (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter validate-single-tag tags)) (len tags))
  )
)

;; ========================================
;; RECORD CREATION FUNCTION
;; ========================================

(define-public (register-new-entry (descriptor (string-ascii 64)) (quantity uint) (territory-tag (string-ascii 32)) 
                                      (description (string-ascii 128)) (metadata-tags (list 10 (string-ascii 32))))
  (let
    (
      (new-entry-id (+ (var-get record-index-counter) u1))
    )
    (asserts! (> (len descriptor) u0) ERR_NAME_VALIDATION)
    (asserts! (< (len descriptor) u65) ERR_NAME_VALIDATION)
    (asserts! (> quantity u0) ERR_VALUE_RANGE)
    (asserts! (< quantity u1000000000) ERR_VALUE_RANGE)
    (asserts! (> (len territory-tag) u0) ERR_REGION_VALIDATION)
    (asserts! (< (len territory-tag) u33) ERR_REGION_VALIDATION)
    (asserts! (> (len description) u0) ERR_NAME_VALIDATION)
    (asserts! (< (len description) u129) ERR_NAME_VALIDATION)
    (asserts! (validate-tag-collection metadata-tags) ERR_NAME_VALIDATION)

    (map-insert entry-vault
      { entry-id: new-entry-id }
      {
        descriptor: descriptor,
        owner: tx-sender,
        quantity: quantity,
        creation-block: block-height,
        territory-tag: territory-tag,
        description: description,
        metadata-tags: metadata-tags
      }
    )

    (map-insert access-registry
      { entry-id: new-entry-id, accessor: tx-sender }
      { 
        authorized: true,
        authorizer: tx-sender,
        authorization-block: block-height
      }
    )
    (var-set record-index-counter new-entry-id)
    (ok new-entry-id)
  )
)

;; ========================================
;; RECORD UPDATE FUNCTION
;; ========================================

(define-public (update-entry-parameters (entry-id uint) (new-descriptor (string-ascii 64)) (new-quantity uint) 
                                           (new-territory-tag (string-ascii 32)) (new-description (string-ascii 128)) 
                                           (new-metadata-tags (list 10 (string-ascii 32))))
  (let
    (
      (entry-record (unwrap! (map-get? entry-vault { entry-id: entry-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (entry-exists? entry-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get owner entry-record) tx-sender) ERR_CALLER_MISMATCH)
    (asserts! (> (len new-descriptor) u0) ERR_NAME_VALIDATION)
    (asserts! (< (len new-descriptor) u65) ERR_NAME_VALIDATION)
    (asserts! (> new-quantity u0) ERR_VALUE_RANGE)
    (asserts! (< new-quantity u1000000000) ERR_VALUE_RANGE)
    (asserts! (> (len new-territory-tag) u0) ERR_REGION_VALIDATION)
    (asserts! (< (len new-territory-tag) u33) ERR_REGION_VALIDATION)
    (asserts! (> (len new-description) u0) ERR_NAME_VALIDATION)
    (asserts! (< (len new-description) u129) ERR_NAME_VALIDATION)
    (asserts! (validate-tag-collection new-metadata-tags) ERR_NAME_VALIDATION)

    (map-set entry-vault
      { entry-id: entry-id }
      (merge entry-record { 
        descriptor: new-descriptor, 
        quantity: new-quantity, 
        territory-tag: new-territory-tag, 
        description: new-description, 
        metadata-tags: new-metadata-tags 
      })
    )
    (ok true)
  )
)

;; ========================================
;; OWNERSHIP TRANSFER FUNCTION
;; ========================================

(define-public (transfer-entry-ownership (entry-id uint) (new-owner principal))
  (let
    (
      (entry-record (unwrap! (map-get? entry-vault { entry-id: entry-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (entry-exists? entry-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-owner? entry-id tx-sender) ERR_CALLER_MISMATCH)
    (asserts! (not (is-eq new-owner tx-sender)) ERR_VALIDATION_ERROR)
    (asserts! (valid-principal? new-owner) ERR_INVALID_PRINCIPAL)

    (map-set entry-vault
      { entry-id: entry-id }
      (merge entry-record { owner: new-owner })
    )

    (map-set access-registry
      { entry-id: entry-id, accessor: new-owner }
      {
        authorized: true,
        authorizer: tx-sender,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; EMERGENCY OVERRIDE FUNCTION
;; ========================================

(define-public (execute-emergency-transfer (entry-id uint) (new-owner principal) (justification (string-ascii 64)))
  (let
    (
      (entry-record (unwrap! (map-get? entry-vault { entry-id: entry-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender DEPLOYMENT_AUTHORITY) ERR_CALLER_MISMATCH)
    (asserts! (entry-exists? entry-id) ERR_RECORD_NOT_FOUND)
    (asserts! (valid-principal? new-owner) ERR_INVALID_PRINCIPAL)
    (asserts! (> (len justification) u0) ERR_NAME_VALIDATION)
    (asserts! (< (len justification) u65) ERR_NAME_VALIDATION)
    (asserts! (not (is-eq new-owner (get owner entry-record))) ERR_VALIDATION_ERROR)

    (map-set entry-vault
      { entry-id: entry-id }
      (merge entry-record { owner: new-owner })
    )

    (map-set access-registry
      { entry-id: entry-id, accessor: new-owner }
      {
        authorized: true,
        authorizer: DEPLOYMENT_AUTHORITY,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

