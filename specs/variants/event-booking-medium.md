# Event booking medium variant

These requirements extend the smaller variant, and all earlier requirements and functional tasks still apply.

The owner of an event can add registered users as co-organizers by username and remove them. Co-organizers can edit the event's title, description, start time, and capacity and can see its attendee and waiting lists. Co-organizers see these events and their co-organizer lists in their account.

Events are public by default, and the owner can make an event private or public when creating or editing it. A private event is visible only to its owner, co-organizers, and invited users, and it does not appear in the public event list. The owner and co-organizers can invite registered users to a private event by username, see its invitation list, and remove invitations. Invited users see the event in their account and can reserve a seat. When a public event becomes private, every user with an active reservation is invited automatically. Removing an invitation cancels the user's active reservation with the usual promotion and removes the event from their reservation history.

Each confirmed reservation, including one promoted from the waiting list, has a ticket code that its holder can see. Cancelling a reservation makes its code invalid. The owner and co-organizers record attendance by entering a ticket code on the event's attendance page. A code can be used once, for its own event, while its reservation is confirmed and the event is not cancelled. The attendee list shows when each attendee arrived, and each holder sees their own arrival.

| Scenario | Expected result |
| --- | --- |
| Add a co-organizer, change the event title through that account, and then remove the co-organizer. | The new title persists, and the event disappears from the removed account's co-organized events. |
| Create a private event and invite one of two other accounts. | The invited account sees the event in its account and reserves a seat, and the event is missing from the public list. |
| Record attendance with a confirmed attendee's ticket code. | The attendee list shows that attendee as arrived with the arrival time. |
