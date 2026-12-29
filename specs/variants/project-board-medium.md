# Project board medium variant

These requirements extend the smaller variant, and all earlier requirements and functional tasks still apply.

Editors can add and remove dependencies between tasks of one project, and all members can see them. Dependencies that would form a cycle, including a task depending on itself, are rejected. Changing a task to done is rejected unless every task it depends on is already done. Editors can delete tasks, which also deletes their comments and every dependency involving them.

The owner can promote editors to manager, demote managers to editor, and remove managers. Managers have all editor permissions and can also invite and remove editors and readers. The owner can transfer ownership to a manager, and the former owner then becomes a manager.

| Scenario | Expected result |
| --- | --- |
| Make task B depend on task A, try to mark B done, then delete A and mark B done. | Marking B done is rejected while A is open, and after A is deleted B can be marked done. |
| Promote an editor to manager and invite a reader as that manager. | The reader can view the project. |
| Transfer ownership to a manager. | The former owner is listed as a manager, and the new owner can delete the project. |
