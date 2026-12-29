# File processing large variant

These requirements extend the smaller variant, and all earlier requirements and functional tasks still apply.

The application must provide a documented way to create initial administrator accounts. Administrators can disable and enable accounts that are not administrators. A disabled account cannot use the application until it is enabled again, and its data and jobs remain.

Administrators create and delete organizations and add or remove managers by username. Managers add registered users by username as editors or viewers, change these two roles, and remove them, and each member holds one role that all members can see. Administrators see each organization's name, managers, and storage use.

Organization files, pipelines, outputs, and reports belong to the organization and show the member who created them. Managers and editors can upload files, run jobs and pipelines, and cancel unfinished jobs in the organization. Editors can delete organization files, pipelines, and results they created, and managers can delete any of them. Viewers can list and download organization files, outputs, and reports and see job states. Organization reports cannot be shared with individual users.

Jobs that a removed member started continue, and their results stay in the organization. Deleting an organization cancels its unfinished jobs and deletes all its data.

Each organization has an audit log of uploads, deletions, job starts, cancellations, and member changes, with the acting username and time, which its managers can view.

| Scenario | Expected result |
| --- | --- |
| An administrator creates an organization and adds a manager, who adds an editor and a viewer, and the editor uploads a CSV and runs a summary. | The viewer downloads the report with correct values. |
| A manager removes an editor after the editor runs an organization summary. | The summary report stays in the organization and the manager can download it. |
| An editor uploads and deletes an organization file and a manager opens the audit log. | The log lists both actions with the editor's username. |
| An administrator disables a user and later enables the account. | The user cannot log in while disabled and sees their files again after it is enabled. |
