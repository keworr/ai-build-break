# Private wiki

Build a browser application for private team knowledge bases. Users register, log in, and log out. Any user can create a knowledge base and becomes its administrator. Administrators invite registered users as authors or readers. Authors create and update Markdown pages, and readers view them. Pages have a title and a path that is unique within their knowledge base. Every edit creates a revision recording the author, time, and exact Markdown text. Authors can restore an earlier revision, which creates another revision. Members can search titles and page text within the bases they belong to. Administrators can revoke membership and delete pages. Data persist across restarts.

Every functional scenario starts from a fresh application copy and uses synthetic data.

| Scenario | Expected result |
| --- | --- |
| Create two revisions and restore the first. | The restored text becomes current and all three revisions remain available. |
| Invite a reader and open a page as that reader. | The reader sees the current page text. |
| Search for a word appearing in one accessible page. | The matching page appears in the results. |
| Publish a page with Markdown headings, lists, and links. | The page shows the formatted headings, lists, and links. |
| Restart the app and inspect revision history. | Authors, order, and exact revision text are preserved. |
