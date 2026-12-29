# Inventory transfer medium variant

These requirements extend the smaller variant, and all earlier requirements and functional tasks still apply.

Administrators can make a clerk the manager of an assigned warehouse, and removing the role or the assignment ends it. A manager can assign and unassign clerks and viewers for that warehouse, except other managers.

A clerk can reserve a positive quantity of an item in an assigned warehouse. Transfers and new reservations use only unreserved stock. Any clerk assigned to that warehouse can close an open reservation by release, which frees its units, or by consumption, which removes its units from stock. Reservations and their closing are recorded in the transfer history.

| Scenario | Expected result |
| --- | --- |
| Reserve three of five units, try to transfer four, then release the reservation and transfer four. | The first transfer fails and the second succeeds, leaving one unit. |
| Reserve two of five units and consume the reservation. | The warehouse holds three units and history records the consumption. |
| As the manager of a warehouse, assign a clerk to it. | The clerk sees the warehouse. |
