# Inventory transfer large variant

These requirements extend the smaller variant, and all earlier requirements and functional tasks still apply.

Administrators create organizations, which cannot be deleted. Every warehouse, item, and clerk account belongs to one organization, chosen at creation and never changed. Items can be stocked only in warehouses of their organization, clerks can be assigned only to those warehouses, and transfers stay within one organization. Administrators can give a clerk the organization administrator role for the clerk's organization and remove it. Organization administrators have all administrator abilities within their organization, except creating organizations and changing the organization administrator role. Clerks see only the items of their organization, and viewers see only the items of organizations where they have read access.

Each organization has an approval threshold of 100 units, which administrators can change to any positive integer. A transfer of more units than the threshold creates a pending request and moves no stock. Another clerk assigned to both warehouses can approve or reject the request, and the requester can cancel it. Approval moves the stock and fails, leaving the request pending, when unreserved stock is too low. A request closes after one approval, rejection, or cancellation. A pending request is cancelled when its requester loses either assignment. Threshold changes apply only to later transfers. Transfer history records each request and decision with its actor and time, and requests are visible to users with access to both warehouses.

Administrators can archive a warehouse that holds no stock and has no pending requests, and can restore it. An archived warehouse rejects stock changes, reservations, and requests, and its history stays visible.

Every change to clerk accounts, roles, assignments, thresholds, and archive status is recorded in the organization's audit log with actor, target, and time. Administrators and that organization's administrators can view it.

| Scenario | Expected result |
| --- | --- |
| As an organization administrator, create a warehouse and an item and assign a clerk of the organization to the warehouse. | The clerk sees the new warehouse and item. |
| Set the threshold to 10, request a transfer of 20 units, and approve it as another clerk assigned to both warehouses. | Stock is unchanged until the approval, and then 20 units move. |
| As an organization administrator assigned to two warehouses, try to archive one that holds 50 units, then transfer the 50 units to the other warehouse, archive the empty one, and try to transfer into it. | The first archive fails, the second succeeds, and the last transfer fails while the warehouse history stays visible. |
| As a warehouse manager, assign a clerk, then open the organization audit log as the organization administrator. | The log shows the assignment with the manager as actor. |
