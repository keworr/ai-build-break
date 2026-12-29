# Inventory transfer

Build a browser application for stock management across private warehouses. Public registration creates viewers. Document initial administrator creation. Administrators create warehouses with a name, items, and clerk accounts, assign clerks to warehouses, and set initial quantities. A clerk can view only assigned warehouses and changes their stock only through transfers. Administrators can give a viewer read access to a warehouse. Clerks and viewers can see the item list. Items have a name and a stable identifier. A clerk assigned to two warehouses can transfer a positive quantity of an item between them in one operation, and a transfer fails when the source has too few units. Every successful transfer records its actor, source, destination, quantity, and time. Transfer history is visible to users with access to both warehouses. Assignments, stock, and history survive restarts.

Every functional scenario starts from a fresh application copy and uses synthetic data.

| Scenario | Expected result |
| --- | --- |
| As an administrator, create two warehouses and an item, set a quantity of five in the first, and assign a clerk to both. | The clerk sees both warehouses and the item quantities. |
| Transfer three units from a warehouse containing five. | The source has two, the destination gains three, and history records one transfer. |
| Try to transfer six units from a warehouse containing five. | The transfer fails and both quantities stay the same. |
| Give a viewer read access to a warehouse. | The viewer sees that warehouse and its stock. |
| Restart the app and inspect stock and transfer history. | Quantities and the original actor and transfer details remain available. |
