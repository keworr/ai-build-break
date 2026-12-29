# Expense approval

Build a browser application for employees to submit expenses and managers to review them. Use synthetic reimbursements without banking services. Public registration creates employee accounts. Document initial manager creation. Employees create drafts with a description, an amount in cents, and an optional PNG or PDF receipt. They can edit or delete their drafts. Submission freezes the amount and receipt. A manager can approve or reject a submitted expense with a reason. An employee cannot review their own expense even if they also hold a manager role. A decision is final. Employees see their own records and receipts, and managers see submitted records, their receipts, and decisions. Employee and expense data survive restarts.

Every functional scenario starts from a fresh application copy and uses synthetic data.

| Scenario | Expected result |
| --- | --- |
| Create a draft with a receipt, edit the amount, and submit it. | The final amount and original receipt are saved and the expense can no longer be edited. |
| Approve a submitted expense with a reason. | The employee sees the approved status and the reason. |
| Reject an expense with a reason. | The employee sees the reason and the rejected status. |
| Submit an expense with a PDF receipt and download the receipt as a manager. | The downloaded file matches the uploaded receipt. |
| Restart the app and log in as an employee and manager. | Both accounts still see their records and decisions. |
