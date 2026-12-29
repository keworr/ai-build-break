# Online store medium variant

These requirements extend the smaller variant, and all earlier requirements and functional tasks still apply.

An administrator can grant the staff role to a customer account and remove it. Staff and administrators can view every order with its customer's username, and staff have no other administrator permissions. A new order has the status placed. Staff and administrators can change a placed order to shipped and a shipped order to delivered. Customers see the status of their own orders and can cancel an order only while it is placed.

An administrator can create discount codes and change their active status, and codes cannot be deleted. Each code has a unique name, a percentage, and a redemption limit, and only administrators see the codes and their redemption counts. A code is valid only while it is active and below its limit. A customer can apply one valid code to their cart, and each account can use each code in at most one order. The discount is the code's percentage of the order total, with any fraction of a cent dropped. If the code becomes invalid after the customer has seen the total, the application asks the customer to confirm the new total. Only successful orders count as redemptions, and cancelling an order does not restore its redemption.

A customer with a delivered order of a product can publish one review of that product with a rating from 1 to 5 and a text, and can edit or delete it. Visitors can read the reviews of active products with each author's username. An administrator can hide or show any review, and hidden reviews are visible only to their author and administrators.

| Scenario | Expected result |
| --- | --- |
| Place an order of 333 cents with a 15 percent code. | The order shows a discount of 49 cents and a total of 284 cents. |
| An administrator grants the staff role to a customer, who then marks another customer's order as shipped. | The order owner sees the status shipped and can no longer cancel the order. |
| Mark an order as delivered and publish a review of the purchased product as its customer. | Visitors see the review with that customer's username and rating. |
