# Project board large variant

These requirements extend the smaller variant, and all earlier requirements and functional tasks still apply.

Any user can create an organization and becomes its first administrator. Administrators can add and remove organization members and promote members to administrator or demote them. An organization always keeps at least one administrator. Organization members can see the organization name and member list.

Organization members can create projects inside the organization and become their owners. Only organization members can be invited to these projects, and a project created inside or outside an organization stays there. For every project in their organization, administrators can see its title and owner, delete it, and make any organization member, including themselves, its owner. The former owner then becomes a manager, and the new owner has full owner access. Removing an organization member also removes them from all its projects, and a member who owns one of its projects cannot be removed. Administrators can delete an organization only when it has no projects.

Project owners and managers can create a read-only share link for a task with an expiry they choose. Anyone with a link, including visitors without an account, can view the task's current title, description, status, assignee, and comments with their authors. Owners and managers can list and revoke their project's links. A link stops working after expiry, revocation, or deletion of its task or project.

Users can search task titles and descriptions in all projects where they are members.

| Scenario | Expected result |
| --- | --- |
| Open an organization project as an organization administrator who is not a member of it. | The administrator sees the project title and owner. |
| Make another organization member the owner of a project as an organization administrator. | The new owner can invite an organization member, and the former owner is listed as a manager. |
| Create a share link for a task, open it without a session, revoke it, and open it again. | The first visit shows the task and its comments, and the second visit no longer shows them. |
| Search for a word found in two tasks of one project. | The results list both tasks. |
