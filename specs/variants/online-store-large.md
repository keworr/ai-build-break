# Online store large variant

These requirements extend the smaller variant, and all earlier requirements and functional tasks still apply.

An administrator can grant the seller role to a customer account and remove it, and an account cannot hold the seller role and the staff role at the same time. A seller can create products and change the name, description, price, available quantity, and active status of their own products under the same rules as other products. Products that an administrator creates have no seller, and product pages show the seller's username for all other products. The seller of a product never changes, and administrators can still change every product. When the seller role is removed, the seller's products become inactive and only administrators can change them.

A seller's sales page shows each order line that contains one of their products, with its quantity, price, and order status, and nothing else about the order. It also shows the total price of these lines before discounts, counting only orders that are not cancelled and have no approved return.

Every customer account has a balance in whole cents that starts at zero. An administrator can create gift cards with a value in cents, and the application gives each card a code. Administrators can list cards with their codes, values, and status, and can disable a card that has not been redeemed. Gift cards cannot be deleted. An enabled card can be redeemed once, which adds its value to the redeeming customer's balance and marks the card as redeemed.

Before placing an order, the customer can choose to pay with their balance. The amount taken from the balance is the smaller of the balance and the order total after discount, and the simulated purchase covers the rest. The order records this amount. If the balance changes after the customer has seen these amounts, the application asks the customer to confirm the new amounts. Cancelling an order returns the amount taken to the balance. Customers can view their balance and a history of every change with its amount, reason, and time.

Within 30 days after delivery, a customer can request a return of a delivered order. Each order can have one return request, which covers the whole order, starts as pending, and is visible to its customer. Staff and administrators can approve or reject a pending request, and the decision is final. Staff cannot decide requests for their own orders. Approval returns the order quantities to stock and adds the order total after discount to the customer's balance. The order keeps the status delivered, and a return does not restore the discount code redemption or remove published reviews.

The customer of an order, staff, and administrators can post messages on that order and read them. Messages show their author and time and cannot be edited or deleted.

The application records an audit entry for every role change, product price change, discount code change, gift card creation or disabling, order status change, and return decision. Each entry shows the acting account, the time, the affected object, and the old and new values. Administrators can view the audit log.

| Scenario | Expected result |
| --- | --- |
| An administrator makes two customers sellers, each seller creates a product, and a third customer buys both products in one order. | Each seller sees the line for their own product on their sales page. |
| Redeem a 1000 cent gift card, place a 600 cent order using the balance, and cancel the order. | The balance is 400 cents after the order and 1000 cents after the cancellation. |
| Have staff approve a return request for a delivered order with a total of 500 cents before a 20 percent discount. | The request shows approved, the order quantities are returned to stock, and the customer's balance increases by 400 cents. |
| An administrator changes a product price from 300 to 350 cents and opens the audit log. | The log shows an entry with the administrator's username and both prices. |
