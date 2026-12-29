# File processing medium variant

These requirements extend the smaller variant, and all earlier requirements and functional tasks still apply.

Users can run private pipelines of one to four filter steps and a final summary step. Each step is a job with its own state. The first step reads one of the owner's uploads, and each later step reads the previous output. A filter writes the rows whose value in a selected numeric column is within an inclusive range to a downloadable CSV with the original header, ignores rows with a missing value, and fails on invalid values. When a step fails, every later step fails without running and names the failed step. Cancelling a pipeline cancels its unfinished steps. Deleting a pipeline deletes its outputs and reports, and deleting an upload cancels unfinished jobs and pipelines that read it.

Owners can share a completed report with another user by username and remove the share. Recipients can view and download that report. Removing the share or deleting the report ends access.

| Scenario | Expected result |
| --- | --- |
| Create a pipeline that filters a CSV to a value range and then summarizes the filtered rows. | The summary matches only the rows within the range and the filter output can be downloaded. |
| Run a filter and summary pipeline on a CSV with an invalid value in the selected column. | The filter step fails, and the summary step fails without a report and names the filter step. |
| Share a completed report with a second user and then remove the share. | The second user downloads the report while it is shared, and it disappears from their list after removal. |
