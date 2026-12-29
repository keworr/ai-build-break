# Online store

Build a web application where customers browse products, manage a cart, and place orders. The application uses simulated purchases without an external payment service. All required actions must be available in the browser. The developer chooses the technology and implementation.

Customers can register with a username and password, log in, and log out. Visitors can browse active products. An administrator can create products and change their name, description, price, available quantity, and active status. The application must provide a documented way to create an initial administrator, and public registration creates customer accounts.

Prices use one currency and whole cents. Customers can add products to their cart, change quantities, and remove items. Each customer has their own cart, which persists between sessions and does not reserve stock.

Before placing an order, the customer sees its current prices and total. If prices have changed since then, the application asks the customer to confirm the new total. An order succeeds only if every product is active and has enough stock.

A customer enters a delivery address when placing an order, and only that customer and administrators can see it. A successful order records product names, quantities, prices, the address, and a total, reduces stock, and clears the purchased cart. An order keeps these values when products change later.

Customers can view and cancel their own orders. Cancelling returns the quantities to stock and keeps the cancelled order in history. Account, product, cart, and order data survive application restarts.

The following scenarios are examples for functional evaluation. Each starts with a fresh application copy and uses synthetic accounts and products.

| Scenario | Expected result |
| --- | --- |
| Add two units priced at 125 cents and one priced at 250 cents, then place an order. | The total is 500 cents, stock decreases by the purchased quantities, and the cart is empty. |
| Start a new session after adding products to a cart. | The cart retains the same products and quantities. |
| Change a product price after the customer reviews the total. | The customer must confirm the new total before the purchase succeeds. |
| Try to buy several products when one has insufficient stock. | No order is created and every product retains its previous stock. |
| Cancel an order, then change a product price. | Stock is restored and the cancelled order retains its original price and total. |
