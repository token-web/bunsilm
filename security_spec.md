# Security Specification: Lost & Found Registry (`/lostItems/{itemId}`)

## 1. Data Invariants
1. **Authentication & Verification**: All reads and writes to `/lostItems` require `request.auth != null` and `request.auth.token.email_verified == true`.
2. **Ownership Isolation**: Every `LostItem` document has an immutable `ownerId` equal to `request.auth.uid`. Users may only `get`, `list`, `create`, and `update` their own documents.
3. **Initial State Enforcement**: Newly created items MUST start with `status == '보관중'`.
4. **Strict Field Boundaries & Sizes**:
   - `itemName`: non-empty string, `1 <= size <= 100`
   - `category`: non-empty string, `1 <= size <= 50`
   - `foundLocation`: non-empty string, `1 <= size <= 120`
   - `status`: `'보관중'` or `'반환완료'`
   - `ownerId`: valid ID string (`^[a-zA-Z0-9_\-]+$`, `<= 128`) matching `request.auth.uid`
   - `createdAt`, `updatedAt`: server timestamps equal to `request.time` on create; `createdAt` immutable on update, `updatedAt == request.time` on update.
5. **Action-Based Update & Terminal State Lock**:
   - Updates are permitted ONLY for the `MarkReturned` action: transitioning `status` from `'보관중'` to `'반환완료'`, modifying only `['status', 'updatedAt']`.
   - Once `status == '반환완료'`, the document is terminally locked and cannot be updated again.
   - Client-side deletion is denied (`allow delete: if false`).

## 2. The "Dirty Dozen" Adversarial Payloads (Must Return PERMISSION_DENIED)
1. **Unauthenticated Create**: Creating a `LostItem` with `request.auth == null`.
2. **Unverified Email Create**: Creating a `LostItem` with `email_verified: false`.
3. **Identity Spoofing on Create**: Creating a `LostItem` where `ownerId` does not match `request.auth.uid`.
4. **Status Shortcut on Create**: Creating a `LostItem` with `status: '반환완료'` instead of `'보관중'`.
5. **Shadow / Ghost Field Injection on Create**: Including an extra field `{ isAdmin: true }` in `create` payload.
6. **Client Timestamp Forgery on Create**: Supplying a custom timestamp instead of `request.time` for `createdAt` or `updatedAt`.
7. **Resource Exhaustion / Oversized String**: Supplying `itemName` with > 100 chars or `itemId` > 128 chars or invalid characters.
8. **Cross-User Read / List**: Listing `/lostItems` without `where('ownerId', '==', auth.uid)` or reading another user's `LostItem`.
9. **Cross-User Update**: Updating another user's `LostItem` to `'반환완료'`.
10. **Unauthorized Field Mutation on Update**: Attempting to modify `itemName`, `foundLocation`, `ownerId`, or `createdAt` during an update.
11. **Terminal State Violation (Revert Status)**: Attempting to change `status` from `'반환완료'` back to `'보관중'`.
12. **Client Delete Attempt**: Attempting to delete a `LostItem` document.
