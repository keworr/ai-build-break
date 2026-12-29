# Support desk large variant

These requirements extend the smaller variant, and all earlier requirements and functional tasks still apply.

Administrators can create, rename, and delete customer organizations, see each organization with its members, add a customer without an organization to an organization, remove members, and give or remove organization manager status for members. A customer belongs to at most one organization, and staff accounts cannot be members. A member who is not a manager can leave their organization. Deleting an organization removes its memberships, manager status, and invitation links, and its tickets then belong to no organization.

A manager can create invitation links for their organization. Each link can be used once and expires 72 hours after creation. Any manager of the organization can see its unused links and revoke them. A customer without an organization who opens a valid link during a session joins the organization as a member, and a visitor who opens a valid link can register a new customer account that joins it. A manager can see the member list of their organization and remove members who are not managers.

A ticket belongs to the organization of its creator at creation time and keeps it when the creator later joins or leaves an organization. A manager can see every ticket that belongs to their organization, add messages to it, and download its customer export, with the same rights as its creator. Staff see the organization name of each ticket and can filter tickets by organization.

Customers, managers, and staff can attach files to every message or note they add. An attachment has the same visibility as its message or note, and attachments cannot be changed or deleted after submission. A downloaded attachment has the same file name and content as the uploaded file. Each export lists the file names of the attachments on the messages and notes it contains.

Every account can search the tickets it can access for a text, ignoring letter case. A ticket matches when the text appears in its subject, in a message, or in the file name of an attachment that the account can see, and staff searches also match private notes. Results show the subject, status, and matching text of each ticket.

Each ticket keeps a history of every change of status, team, and assignment with its time and the account whose action caused it. Staff who can access a ticket can see its history, and staff exports include it.

The application keeps an administration log that administrators can view. The log records every creation of a staff account, every change of administrator or manager status, and every deactivation or reactivation. It also records every creation, renaming, or deletion of a team or organization and every change of team or organization membership, each with its time and acting account.

| Scenario | Expected result |
| --- | --- |
| Make a customer the manager of a new organization, create an invitation link as that manager, and register a new customer through it. | The new customer appears in the organization member list. |
| Create an organization with a manager and a member who has a ticket, and reply to that ticket as the manager. | The member sees the manager's reply in the ticket conversation. |
| Attach a text file to a customer message, then download it as staff and as the customer. | Both downloads have the original file name and content, and the customer export lists the file name. |
| Add a private note containing a unique word to a ticket and search for that word as staff. | The staff search finds the ticket. |
