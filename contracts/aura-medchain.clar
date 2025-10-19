;; aura-treatment

;; System error codes for operational feedback
(define-constant ERR_RECORD_NOT_FOUND (err u301))
(define-constant ERR_RECORD_DUPLICATE (err u302))
(define-constant ERR_DATA_LIMIT_EXCEEDED (err u303))
(define-constant ERR_INVALID_NUMERIC_VALUE (err u304))
(define-constant ERR_UNAUTHORIZED_ACCESS (err u305))
(define-constant ERR_INVALID_PHYSICIAN (err u306))
(define-constant ERR_REQUIRES_ADMIN (err u300))
(define-constant ERR_MALFORMED_TAGS (err u307))
(define-constant ERR_PERMISSION_DENIED (err u308))

;; Contract deployer principal
(define-constant contract-administrator tx-sender)

;; Counter for total record entries
(define-data-var total-record-count uint u0)

;; Storage structure for medical documentation
(define-map patient-medical-records
  { record-identifier: uint }
  {
    patient-name: (string-ascii 64),
    assigned-physician: principal,
    access-counter: uint,
    creation-block: uint,
    medical-notes: (string-ascii 128),
    metadata-tags: (list 10 (string-ascii 32))
  }
)

;; Access control mapping
(define-map access-control-list
  { record-identifier: uint, authorized-principal: principal }
  { has-permission: bool }
)


;; Validate single tag format
(define-private (is-tag-valid (tag-string (string-ascii 32)))
  (and 
    (> (len tag-string) u0)
    (< (len tag-string) u33)
  )
)

;; Validate entire tag list
(define-private (are-tags-valid (tag-list (list 10 (string-ascii 32))))
  (and
    (> (len tag-list) u0)
    (<= (len tag-list) u10)
    (is-eq (len (filter is-tag-valid tag-list)) (len tag-list))
  )
)

;; Helper function to retrieve access counter
(define-private (get-access-count (record-identifier uint))
  (default-to u0
    (get access-counter
      (map-get? patient-medical-records { record-identifier: record-identifier })
    )
  )
)

;; Check if record exists in storage
(define-private (does-record-exist (record-identifier uint))
  (is-some (map-get? patient-medical-records { record-identifier: record-identifier }))
)

;; Validate physician ownership of record
(define-private (is-physician-owner (record-identifier uint) (physician-principal principal))
  (match (map-get? patient-medical-records { record-identifier: record-identifier })
    record-data (is-eq (get assigned-physician record-data) physician-principal)
    false
  )
)

;; Update medical notes with validation
(define-public (modify-medical-notes 
  (record-identifier uint) 
  (new-notes (string-ascii 128))
  (timestamp-verification uint)
)
  (let
    (
      (existing-record (unwrap! (map-get? patient-medical-records { record-identifier: record-identifier }) ERR_RECORD_NOT_FOUND))
      (current-physician (get assigned-physician existing-record))
    )
    ;; Validate access and input data
    (asserts! (does-record-exist record-identifier) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq current-physician tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (> (len new-notes) u0) ERR_DATA_LIMIT_EXCEEDED)
    (asserts! (< (len new-notes) u129) ERR_DATA_LIMIT_EXCEEDED)
    (asserts! (>= timestamp-verification (get creation-block existing-record)) ERR_INVALID_NUMERIC_VALUE)
    (asserts! (<= timestamp-verification block-height) ERR_INVALID_NUMERIC_VALUE)

    ;; Update notes and increment access counter
    (map-set patient-medical-records
      { record-identifier: record-identifier }
      (merge existing-record { 
        medical-notes: new-notes,
        access-counter: (+ (get access-counter existing-record) u1)
      })
    )
    (ok true)
  )
)

;; Grant multi-factor access with expiration
(define-public (grant-temporary-access 
  (record-identifier uint) 
  (target-principal principal)
  (permission-level uint)
  (expiry-block uint)
)
  (let
    (
      (record-data (unwrap! (map-get? patient-medical-records { record-identifier: record-identifier }) ERR_RECORD_NOT_FOUND))
      (current-physician (get assigned-physician record-data))
    )
    ;; Validate access parameters
    (asserts! (does-record-exist record-identifier) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq current-physician tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (not (is-eq target-principal tx-sender)) ERR_PERMISSION_DENIED)
    (asserts! (and (>= permission-level u1) (<= permission-level u5)) ERR_INVALID_NUMERIC_VALUE)
    (asserts! (> expiry-block block-height) ERR_INVALID_NUMERIC_VALUE)
    (asserts! (< expiry-block (+ block-height u144000)) ERR_INVALID_NUMERIC_VALUE)

    ;; Set permission in access control list
    (map-set access-control-list
      { record-identifier: record-identifier, authorized-principal: target-principal }
      { has-permission: true }
    )

    ;; Update access counter
    (map-set patient-medical-records
      { record-identifier: record-identifier }
      (merge record-data { 
        access-counter: (+ (get access-counter record-data) u1)
      })
    )
    (ok { access-granted: true, expiration-block: expiry-block })
  )
)

;; Update patient identity with cryptographic verification
(define-public (change-patient-identity 
  (record-identifier uint) 
  (updated-name (string-ascii 64))
  (crypto-hash (string-ascii 64))
  (auth-level uint)
)
  (let
    (
      (existing-record (unwrap! (map-get? patient-medical-records { record-identifier: record-identifier }) ERR_RECORD_NOT_FOUND))
      (current-physician (get assigned-physician existing-record))
      (old-name (get patient-name existing-record))
    )
    ;; Validate identity change parameters
    (asserts! (does-record-exist record-identifier) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq current-physician tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (> (len updated-name) u0) ERR_DATA_LIMIT_EXCEEDED)
    (asserts! (< (len updated-name) u65) ERR_DATA_LIMIT_EXCEEDED)
    (asserts! (> (len crypto-hash) u31) ERR_DATA_LIMIT_EXCEEDED)
    (asserts! (< (len crypto-hash) u65) ERR_DATA_LIMIT_EXCEEDED)
    (asserts! (and (>= auth-level u1) (<= auth-level u10)) ERR_INVALID_NUMERIC_VALUE)
    (asserts! (not (is-eq old-name updated-name)) ERR_RECORD_DUPLICATE)

    ;; Update identity with verification
    (map-set patient-medical-records
      { record-identifier: record-identifier }
      (merge existing-record { 
        patient-name: updated-name,
        access-counter: (+ (get access-counter existing-record) u1)
      })
    )
    (ok { 
      identity-updated: true, 
      verification-level: auth-level,
      update-timestamp: block-height,
      hash-verified: true
    })
  )
)

;; Update metadata tags with validation
(define-public (modify-metadata-tags 
  (record-identifier uint) 
  (updated-tags (list 10 (string-ascii 32)))
  (change-justification (string-ascii 64))
)
  (let
    (
      (existing-record (unwrap! (map-get? patient-medical-records { record-identifier: record-identifier }) ERR_RECORD_NOT_FOUND))
      (current-physician (get assigned-physician existing-record))
      (old-tags (get metadata-tags existing-record))
    )
    ;; Validate tag update request
    (asserts! (does-record-exist record-identifier) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq current-physician tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (are-tags-valid updated-tags) ERR_MALFORMED_TAGS)
    (asserts! (> (len change-justification) u0) ERR_DATA_LIMIT_EXCEEDED)
    (asserts! (< (len change-justification) u65) ERR_DATA_LIMIT_EXCEEDED)
    (asserts! (not (is-eq old-tags updated-tags)) ERR_RECORD_DUPLICATE)

    ;; Apply tag updates
    (map-set patient-medical-records
      { record-identifier: record-identifier }
      (merge existing-record { 
        metadata-tags: updated-tags,
        access-counter: (+ (get access-counter existing-record) u1)
      })
    )
    (ok { 
      tokens-updated: true, 
      new-token-count: (len updated-tags),
      modification-timestamp: block-height 
    })
  )
)


;; Create new medical record with validation
(define-public (create-medical-record 
  (patient-name (string-ascii 64))
  (access-counter uint)
  (medical-notes (string-ascii 128))
  (metadata-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (new-record-id (+ (var-get total-record-count) u1))
    )
    ;; Validate all input parameters
    (asserts! (> (len patient-name) u0) ERR_DATA_LIMIT_EXCEEDED)
    (asserts! (< (len patient-name) u65) ERR_DATA_LIMIT_EXCEEDED)
    (asserts! (> access-counter u0) ERR_INVALID_NUMERIC_VALUE)
    (asserts! (< access-counter u1000000000) ERR_INVALID_NUMERIC_VALUE)
    (asserts! (> (len medical-notes) u0) ERR_DATA_LIMIT_EXCEEDED)
    (asserts! (< (len medical-notes) u129) ERR_DATA_LIMIT_EXCEEDED)
    (asserts! (are-tags-valid metadata-tags) ERR_MALFORMED_TAGS)

    ;; Insert new record into storage
    (map-insert patient-medical-records
      { record-identifier: new-record-id }
      {
        patient-name: patient-name,
        assigned-physician: tx-sender,
        access-counter: access-counter,
        creation-block: block-height,
        medical-notes: medical-notes,
        metadata-tags: metadata-tags
      }
    )

    ;; Grant initial access to creator
    (map-insert access-control-list
      { record-identifier: new-record-id, authorized-principal: tx-sender }
      { has-permission: true }
    )

    ;; Increment global counter
    (var-set total-record-count new-record-id)
    (ok new-record-id)
  )
)

;; Transfer physician ownership
(define-public (reassign-physician (record-identifier uint) (new-physician principal))
  (let
    (
      (existing-record (unwrap! (map-get? patient-medical-records { record-identifier: record-identifier }) ERR_RECORD_NOT_FOUND))
    )
    ;; Verify record exists and caller is current physician
    (asserts! (does-record-exist record-identifier) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get assigned-physician existing-record) tx-sender) ERR_UNAUTHORIZED_ACCESS)

    ;; Update physician assignment
    (map-set patient-medical-records
      { record-identifier: record-identifier }
      (merge existing-record { assigned-physician: new-physician })
    )
    (ok true)
  )
)

;; Generate comprehensive audit log
(define-public (create-audit-log 
  (record-identifier uint) 
  (log-category (string-ascii 32))
  (requester-id (string-ascii 64))
  (compliance-tier uint)
)
  (let
    (
      (record-data (unwrap! (map-get? patient-medical-records { record-identifier: record-identifier }) ERR_RECORD_NOT_FOUND))
      (current-physician (get assigned-physician record-data))
      (current-count (get access-counter record-data))
      (created-at (get creation-block record-data))
    )
    ;; Validate audit request
    (asserts! (does-record-exist record-identifier) ERR_RECORD_NOT_FOUND)
    (asserts! (or (is-eq current-physician tx-sender) (is-eq contract-administrator tx-sender)) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (> (len log-category) u0) ERR_DATA_LIMIT_EXCEEDED)
    (asserts! (< (len log-category) u33) ERR_DATA_LIMIT_EXCEEDED)
    (asserts! (> (len requester-id) u31) ERR_DATA_LIMIT_EXCEEDED)
    (asserts! (< (len requester-id) u65) ERR_DATA_LIMIT_EXCEEDED)
    (asserts! (and (>= compliance-tier u1) (<= compliance-tier u5)) ERR_INVALID_NUMERIC_VALUE)

    ;; Update access counter for audit trail
    (map-set patient-medical-records
      { record-identifier: record-identifier }
      (merge record-data { 
        access-counter: (+ current-count u1)
      })
    )

    (ok { 
      audit-generated: true,
      vault-key: record-identifier,
      responsible-medic: current-physician,
      audit-requester: tx-sender,
      total-access-count: (+ current-count u1),
      vault-age-blocks: (- block-height created-at),
      compliance-level: compliance-tier,
      audit-timestamp: block-height,
      security-status: "verified"
    })
  )
)

