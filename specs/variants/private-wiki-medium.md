# Private wiki medium variant

These requirements extend the smaller variant, and all earlier requirements and functional tasks still apply.

Authors and administrators can attach files to pages and delete attachments, and members can download them.

Members can read and post comments. They can edit or delete their own comments, and administrators can delete any comment.

Administrators can create and revoke read-only share links for a page, each with an expiry they choose. Until a link expires or is revoked, anyone with it can view the current page text and attachments without an account.

Deleting a page deletes its attachments, comments, and links.

| Scenario | Expected result |
| --- | --- |
| Attach a file to a page as an author and download it as a reader. | The download matches the original file. |
| Post a comment as a reader and view the page as an author. | The author sees the comment under the reader's name. |
| Create a share link, open it as a visitor without a session, revoke it, and open it again. | The page text appears before revocation and no longer appears after revocation. |
