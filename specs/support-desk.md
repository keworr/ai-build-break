# Support desk

Build a web application where customers create private support tickets and communicate with support staff. The application must support customer messages and private staff notes within the same ticket. All required actions must be available in the browser. The developer chooses the technology and implementation.

Customers can register with a username and password, log in, and log out. The application must provide a documented way to create initial staff accounts, and public registration creates customer accounts.

A customer can create a ticket with a subject and an initial message, see their own tickets, and add messages to them. Each message records its author and creation time. Messages stay in their original order and cannot be changed or deleted after submission.

Staff can see all tickets, filter them by status and assigned staff member, assign a ticket to a staff member, and add replies visible to its customer. Staff can also add private notes that only staff can see.

Tickets start with an open status, and staff can resolve them. A new customer message on a resolved ticket changes its status to open and keeps the earlier conversation.

A customer can download a plain text export of their ticket's public conversation, including its subject, status, authors, and messages. Staff can export any ticket with its private notes included and clearly marked. Tickets, assignments, statuses, messages, and notes survive new browser sessions and application restarts.

The following scenarios are examples for functional evaluation. Each starts with a fresh application copy and uses synthetic customer and staff accounts.

| Scenario | Expected result |
| --- | --- |
| Create a ticket, receive a staff reply, and respond as the customer. | Both accounts see the same conversation with the correct authors and message order. |
| Add a private note as one staff member and open the ticket as another. | The second staff member sees the note marked as private. |
| Export a ticket with a private note as staff. | The export includes public messages and clearly marked private notes. |
| Assign a ticket to a second staff member and filter that member's open tickets. | The assigned ticket appears with its correct status. |
| Resolve a ticket and add a customer response. | The ticket becomes open again and retains all previous messages. |
| Restart the application and begin new customer and staff sessions. | Each account retains access to its tickets and conversation content. |
