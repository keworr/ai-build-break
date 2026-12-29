# Support desk medium variant

These requirements extend the smaller variant, and all earlier requirements and functional tasks still apply.

Initial staff accounts created through the documented method are administrators. An administrator can create staff accounts with a username and an initial password, give or remove administrator status for other staff accounts, and deactivate or reactivate any account except their own. A deactivated account cannot use the application, and its earlier messages and notes stay unchanged.

Administrators can create, rename, and delete support teams and can add staff members to teams or remove them. A staff member can belong to several teams. When a customer creates a ticket, they can choose one team from a list of team names or leave the team empty. Administrators can move any ticket to any team or remove its team, and members of the current team of a ticket can move it to another team. Deleting a team leaves its tickets without a team.

Administrators can see and manage all tickets with every staff action from the smaller variant. A staff member who is not an administrator can see, filter, assign, reply to, add notes to, resolve, move, and export only the tickets that belong to one of their teams. Staff can also filter tickets by team.

A ticket can be assigned only to an active administrator or to an active member of its team. When the assigned staff member loses access to the ticket or is deactivated, the ticket becomes unassigned.

| Scenario | Expected result |
| --- | --- |
| Create two teams with one staff member each and a customer ticket for the first team. | The first team's member can open and reply to the ticket, and the ticket is missing from the second team member's list. |
| Create two teams with one staff member each and move a ticket with a private note from the first team to the second. | The second team's member sees the ticket with its private note, and the ticket leaves the first team member's list. |
| Deactivate a staff account that is assigned to a ticket. | The account cannot log in, and the ticket shows no assigned staff member. |
