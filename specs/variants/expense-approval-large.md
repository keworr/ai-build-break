# Expense approval large variant

These requirements extend the smaller variant, and all earlier requirements and functional tasks still apply.

An expense above 100,000 cents needs approvals from two different managers of its department. After the first approval, the expense stays submitted and shows one of two approvals, and it becomes approved after the second. A rejection at either step ends the review.

Administrators can give any employee the finance role and remove it. Finance users see approved expenses of all departments with their receipts but without comments, and they can mark any of these expenses except their own as paid with a reference. A payment is final, and the owner sees the paid status and reference. The finance role gives no right to approve or reject.

A manager can delegate review of a department they manage to an employee who does not manage it, with an end time. The delegate can then view, comment on, and decide that department's submitted expenses. A delegate's approval counts as the delegating manager's approval, so the two cannot give both approvals of one expense. The delegation ends at its end time, when the manager revokes it, or when the manager loses that role. Both accounts see the delegation, and the delegate cannot delegate this review again.

Administrators can view an audit log of department, membership, and role changes, delegations, decisions, and payments. Each entry shows the acting account, the action, the affected account or expense, and the time.

| Scenario | Expected result |
| --- | --- |
| Submit an expense of 150,000 cents and approve it as two managers of its department. | The expense shows one of two approvals after the first approval and becomes approved after the second. |
| Give an employee the finance role and mark an approved expense as paid with a reference. | The owner sees the paid status and reference. |
| Delegate review to an employee, approve an expense of 5,000 cents as the delegate, and revoke the delegation. | The approval remains, and the department's expenses leave the former delegate's review list. |
| Rename a department, give an employee the manager role, and approve an expense as that manager, then open the audit log as an administrator. | The log lists the rename, the role change, and the approval with their actors and times. |
