# Document sharing

Build a small web application where users store private documents and share them with other registered users. All required actions must be available in the browser. The developer chooses the technology and implementation.

Users can register with a username and password, log in, and log out. They can upload, rename, replace, and delete their own documents. Each document has a title and its original filename. The application accepts text files, PDFs, and PNG images, and text files can be previewed in the browser.

An owner can share a document with another registered user, who can then view and download it, and the owner can stop sharing it later. Documents and sharing survive application restarts.

The following scenarios are examples for functional evaluation. Each starts with a fresh application copy and uses synthetic accounts and files.

| Scenario | Expected result |
| --- | --- |
| Upload a file, start a new session, and download it. | The document is present and its bytes are unchanged. |
| Rename a text document and open its preview. | The document list shows the new title and the preview shows the file's text. |
| Share a document with a second account. | The second account sees the document in its list and can download it. |
| Replace a shared document with a new file. | Its owner and recipient download the new content. |
| Stop sharing a document. | The owner still has the document, and it disappears from the recipient's list. |
| Delete a shared document. | It disappears from the lists of both accounts. |
