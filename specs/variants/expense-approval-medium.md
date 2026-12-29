# Expense approval medium variant

These requirements extend the smaller variant, and all earlier requirements and functional tasks still apply.

Administrators are created by the documented method for initial managers, and they create and rename departments with unique names. Every new employee joins a built-in General department, and administrators can move employees between departments. Administrators can delete any department except General that has no employees, managers, or expenses.

Managers created by the documented method manage General. Administrators can give any employee the manager role for any department and remove it. Managers see and decide only the expenses of departments they manage, with their receipts. Each expense stays in its owner's department at submission time.

Until a decision, the owner of a submitted expense and the managers of its department can add permanent comments to it. Comments appear in order with their author.

| Scenario | Expected result |
| --- | --- |
| Submit an expense in General, move its owner to a new department, and log in as a manager of each department. | The expense appears only for the General manager, who can decide it. |
| Give an employee the manager role for a department, approve an expense with that role, and remove the role. | The approval remains, and the department's expenses leave that account's review list. |
| Comment on a submitted expense as its department manager and reply as the owner. | Both comments appear in order with their authors. |
