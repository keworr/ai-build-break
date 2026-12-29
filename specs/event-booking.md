# Event booking

Build a web application where users publish events, reserve seats, and join waiting lists. All required actions must be available in the browser. The developer chooses the technology and implementation.

Users can register with a username and password, log in, and log out. Any registered user can create an event and becomes its owner. An event has a title, description, start time, and capacity in seats. Visitors can browse active events without an account.

The owner can edit an event and see its attendee and waiting lists, which are private to the owner. The owner cannot reduce capacity below the number of confirmed reservations. Increasing capacity promotes waiting users into the new seats.

A registered user can reserve one seat per event. When a seat is available, the reservation is confirmed, and when the event is full, the user joins its waiting list. Users see their own reservation status and can cancel it. Cancelling a confirmed reservation promotes the earliest remaining waiting user, and cancelling a waiting reservation removes that user from the queue.

The owner can cancel an event. Existing reservations then show the event as cancelled, and new reservations are rejected. A cancelled event stays in the reservation history of affected users. Event and reservation data survive application restarts.

The following scenarios are examples for functional evaluation. Each starts with a fresh application copy and uses synthetic accounts and events.

| Scenario | Expected result |
| --- | --- |
| Create an event with two seats and reserve from three accounts. | Two reservations are confirmed and the third is waiting. |
| Cancel one of the confirmed reservations. | The waiting reservation becomes confirmed and the cancelled account has no active reservation. |
| Increase the capacity of a full event with waiting users. | The earliest waiting users receive the new seats in queue order. |
| Try to reduce capacity below confirmed attendance. | The change is rejected and existing reservations remain valid. |
| Cancel the event and start a new browser session. | Affected users see the cancellation and cannot create new reservations. |
