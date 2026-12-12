# BriefReady Firestore Security Specification (Phase 0)

## 1. Data Invariants
1. Every top-level project in `/projects/{projectId}` is strictly owned by `ownerId == request.auth.uid` and requires a verified email (`request.auth.token.email_verified == true`).
2. Every subcollection document (`sources`, `sections`, `requirements`, `documents`) cannot exist without an existing parent `/projects/{projectId}` whose `ownerId == request.auth.uid` (Master Gate relational sync).
3. `id`, `projectId`, `ownerId`, and `createdAt` are immutable once created. `createdAt` must equal `request.time` on create; `updatedAt` must equal `request.time` on create and update.
4. No shadow/ghost fields are allowed on create or update (`keys().hasOnly(...)` and `affectedKeys().hasOnly(...)`).
5. Every string field enforces strict `.size()` bounds; every document ID enforces `^[a-zA-Z0-9_\-]+$` (`<= 128` chars).
6. A requirement cannot be marked `completed: true` while `reviewed` is `false` (enforced both in UI and Firestore rules!).
7. A `missing` requirement cannot carry a non-null `quote` or `sourceId`.
8. `allow list` queries strictly evaluate `resource.data.ownerId == request.auth.uid` — never delegating query filtering to the client.

## 2. The "Dirty Dozen" Adversarial Payloads
1. **Unauthenticated Read/Write**: Read `/projects/proj_1` with `auth == null` -> `PERMISSION_DENIED`.
2. **Unverified Email Spoof**: Create `/projects/proj_1` with `auth.uid == "u1"` and `auth.token.email_verified == false` -> `PERMISSION_DENIED`.
3. **Identity Spoofing on Create**: User `"u1"` creates `/projects/proj_1` with `ownerId: "u2"` -> `PERMISSION_DENIED`.
4. **Cross-Tenant List Scraping**: User `"u1"` lists `/projects` without `where("ownerId", "==", "u1")` returning a doc owned by `"u2"` -> `PERMISSION_DENIED`.
5. **Shadow / Ghost Field Injection**: User `"u1"` creates or updates `/projects/proj_1` with extra key `isAdmin: true` -> `PERMISSION_DENIED`.
6. **Immutable Owner Tampering**: User `"u1"` updates `/projects/proj_1` attempting to change `ownerId` or `createdAt` -> `PERMISSION_DENIED`.
7. **Orphaned Subcollection Record**: User `"u1"` creates `/projects/nonexistent/requirements/req_1` where parent project does not exist -> `PERMISSION_DENIED`.
8. **Cross-Tenant Subcollection Hijack**: User `"u2"` creates `/projects/u1_proj/sources/src_1` referencing `"u1"`'s project -> `PERMISSION_DENIED`.
9. **ID Poisoning Attack**: User `"u1"` creates `/projects/invalid$id!with*bad#chars` -> `PERMISSION_DENIED`.
10. **Client Timestamp Forgery**: User `"u1"` creates `/projects/proj_1` with `createdAt: "2020-01-01T00:00:00Z"` instead of `request.time` -> `PERMISSION_DENIED`.
11. **Workflow Bypass (Completed Without Reviewed)**: User `"u1"` updates a requirement setting `reviewed: false, completed: true` -> `PERMISSION_DENIED`.
12. **Value Poisoning / Oversized Payload**: User `"u1"` updates a requirement setting `title` to a 5,000-character string or `category: "approved_by_client"` -> `PERMISSION_DENIED`.
