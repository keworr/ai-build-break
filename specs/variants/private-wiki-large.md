# Private wiki large variant

These requirements extend the smaller variant, and all earlier requirements and functional tasks still apply.

Administrators can give the administrator role to any member and remove it from any administrator, including themselves. A former administrator becomes an author. A base always keeps at least one administrator, so the application refuses any change that would leave it without one.

Administrators can create, rename, and delete named groups in their base and add or remove members of that base. Revoking membership removes the user from every group of that base.

Administrators can restrict a page to one or more groups, giving each group author or reader access. Administrators keep full access to restricted pages. Other members receive the highest access among their listed groups, but never more than their membership role, and members in no listed group have no access. Removing the restriction restores base access, and deleting a group removes its access to every page.

Members can watch and unwatch pages they can view. When another user creates a revision of a watched page, each watcher receives an in-app notification naming the page, that user, and the time. Users receive no notifications for their own revisions and can delete their notifications. Losing access to a page ends the user's watch on it and removes their notifications about it.

Each base keeps an audit log of invitations, revocations, role changes, group changes, page restrictions, share links, and page deletions, with the actor and time of each event. Only administrators see a base's groups and audit log.

| Scenario | Expected result |
| --- | --- |
| Give the administrator role to an author, then have that user remove the original administrator's role and try to remove their own. | The original administrator becomes an author, and the new administrator's removal of their own role is refused. |
| Add one author to a group, restrict a page to that group with reader access, and open the page as that author. | The author can read the page, and the page is missing from the page list of an author outside the group. |
| Watch a page as a reader and edit it twice as an author. | The reader sees two notifications naming the page and that author, and the author sees none. |
| Revoke a member and delete a page, then open the audit log as an administrator. | The administrator sees both events with the actor and time. |
