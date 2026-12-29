# Document sharing medium variant

These requirements extend the smaller variant, and all earlier requirements and functional tasks still apply.

Owners choose reader or editor permission when sharing and can change it later. Readers have the recipient access described above, and editors can also rename the document and replace its file.

Any user can create a named group and becomes its owner and first member. The group owner can rename or delete the group and add or remove registered users as members. Members see the group name and member list, and any member except the owner can leave. A document owner can give any group they belong to reader or editor permission on a document, and each member has that permission while they belong to the group. A user with several permissions on a document receives the highest one. Deleting a group removes every permission given to it.

Users who can read a document can see and add its comments. Each comment shows its author's username and creation time. Authors can delete their own comments, and the document owner can delete any comment on it. Deleting a document deletes its comments.

| Scenario | Expected result |
| --- | --- |
| Give a second account editor permission, then rename and replace the document as that account. | The owner sees the new title and downloads the new content. |
| Share a document with a group that has two other members, then remove one of them from the group. | The remaining member can still download the document, and it disappears from the removed member's list. |
| As a reader, add a comment to a shared document. | The owner sees the exact comment text with the reader's username as its author. |
