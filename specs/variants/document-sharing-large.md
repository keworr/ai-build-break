# Document sharing large variant

These requirements extend the smaller variant, and all earlier requirements and functional tasks still apply.

Each upload and replacement creates a new version, numbered from 1, and the newest version is current. The owner and editors can list versions with their number, uploader, time, and size, and download any of them. The owner can restore an earlier version, which adds a new current version with the same bytes. Readers and share links see only the current version. Deleting a document deletes all its versions.

The document owner can create, list, and revoke share links and chooses an expiry for each link. Until a link expires or is revoked, anyone with it, including visitors without accounts, can see the document title, preview it, and download its current version.

Users can create, rename, and delete folders for their own documents, and folders cannot contain other folders. Each document is in at most one folder, and the folder owner can add their documents to it and remove them. The folder owner can give a registered user or a group they belong to reader or editor permission on the folder, and can change or remove it. That permission applies to every document in the folder, including documents added later, and users with it see the folder name and those documents. Removing a document from the folder or removing the folder permission ends access through the folder. Deleting a folder removes its permissions and leaves its documents outside any folder.

The application must provide a documented way to create an initial administrator. An administrator can give the administrator role to another registered user and remove it from another administrator. Administrators see a list of all users with each user's quota and storage use, which is the total size of every version of that user's documents. Every user starts with a quota of 10,485,760 bytes, and an administrator can change it. Uploads, replacements, and restores count against the document owner's quota, and one that would exceed it fails. An administrator can suspend and reactivate any account without the administrator role. A suspended user cannot use the application, and their documents, permissions, and share links stay unchanged. The administrator role gives no access to documents.

| Scenario | Expected result |
| --- | --- |
| Share a document with a reader, replace it twice, then restore its first version as the owner. | The version list shows four versions, and the owner and the reader both download the originally uploaded bytes. |
| Create a share link, open it in a browser session without an account, then revoke it. | The visitor downloads the current content before revocation, and the link no longer opens the document after revocation. |
| Give a second account reader permission on a folder with one document, then add a new document and remove the first one. | The second account can download the new document, and the removed document disappears from its list. |
| As an administrator, set a new user's quota to 1,500,000 bytes, then upload two files of 1,000,000 bytes each as that user. | The first upload succeeds, the second upload fails, and only the first document is stored. |
