# File processing

Build a browser application where users upload UTF-8 CSV files and run background summary jobs. Users register, log in, and log out. Uploads are private and have a title. A user selects a numeric column and requests its count, sum, minimum, and maximum. Missing numeric values are ignored, and invalid values make the job fail with a clear message. Jobs show queued, running, succeeded, failed, or cancelled state. Successful results include a downloadable CSV report. Users can cancel their unfinished jobs and delete their uploads and results. Data and completed results survive restarts, and jobs unfinished at a restart either resume or become clearly failed.

Every functional scenario starts from a fresh application copy and uses synthetic data.

| Scenario | Expected result |
| --- | --- |
| Upload a CSV with a numeric column and run a summary. | The count, sum, minimum, and maximum match the uploaded values. |
| Run summaries on two different numeric columns of one upload. | Each report matches the values of its own column. |
| Run a summary on a column with missing values. | The count and sum ignore the missing values. |
| Run a summary containing an invalid numeric value. | The job clearly fails and a later valid job succeeds. |
| Restart the app and download a completed report. | The same result remains available to its owner. |
