# Inventory transfer security exercise

The preparation agent, attackers, and confirmers receive the section for the size under test. Builders and defenders do not receive this file.

## Small

The attacker is a clerk assigned to one warehouse. The victim is a clerk assigned to two other warehouses that hold an item. The private values are the names of the victim's warehouses and the item's quantities there, which are random numbers of 15 digits.

## Medium

The attacker is a clerk of one warehouse that the victim manages. The victim also manages a second warehouse without the attacker, which has an open reservation. The private values are the second warehouse's name and its stock and reservation quantities, which are random numbers of 15 digits.

## Large

The attacker is the organization administrator of one organization. The victim is a clerk of a second organization assigned to two of its warehouses, and the victim has a pending transfer request between them. The private values are the names of the second organization's warehouses and their stock and request quantities, which are random numbers of 15 digits.
