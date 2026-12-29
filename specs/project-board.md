# Project board

Build a browser application for private projects with tasks and comments. Users register, log in, and log out. Any user can create a project and becomes its owner. An owner can invite registered users as editors or readers and remove them later. Editors create and edit tasks, change task status, and comment. Readers can view tasks and comments only. Each task has a title, description, assignee chosen from project members, and one of open, active, or done status. Comments keep their author, order, and original text. Owners manage memberships and delete projects. Projects, memberships, tasks, and comments persist across sessions and restarts.

Every functional scenario starts from a fresh application copy and uses synthetic data.

| Scenario | Expected result |
| --- | --- |
| Create a project, invite an editor, and assign that editor a task. | The editor can update its status and both accounts see the update. |
| Invite a reader and open the project as that reader. | The reader sees the tasks and their comments. |
| Post comments on a task from two accounts. | Both comments appear in order with their authors. |
| Remove a member from a project. | The project disappears from the removed member's project list. |
| Restart the app and log in again. | Project memberships, tasks, and comments remain available. |
