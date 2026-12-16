
### Query 01 – Email Records Overview

**SPL Query:**
```spl
source="phishing_email_dataset (1).csv"
| table Email_ID Timestamp Sender Receiver Subject URL Attachment Priority Analyst_Notes
```

**Purpose:**

This query retrieves email records from the specified CSV source and displays important email fields in a structured table for phishing email investigation.

### Query 02 – Sender Email Analysis

**SPL Query:**

```spl
source="phishing_email_dataset (1).csv"
| rex field=_raw "(?<Email_ID>[^,]+),(?<Timestamp>[^,]+),(?<Sender>[^,]+),(?<Receiver>[^,]+),(?<Subject>[^,]+),(?<URL>[^,]+),(?<Attachment>[^,]+),(?<Priority>[^,]+),(?<Analyst_Notes>.*)$"
| stats count by Sender
| sort -count
```

**Purpose:**

This query extracts email fields from raw email records, counts the number of emails sent by each sender, and sorts the results in descending order. It helps identify email senders and analyze their email activity during phishing investigation.


### Query 03 – Sender Domain Analysis

**SPL Query:**

```spl
source="phishing_email_dataset (1).csv"
| rex field=_raw "^[^,]+,[^,]+,(?<Sender>[^,]+),"
| rex field=Sender "@(?<Domain>[^@]+)$"
| stats count by Domain
| sort -count
```

**Purpose:**

This query extracts email sender domains, counts the number of emails received from each domain, and sorts the results in descending order. It helps identify frequently appearing sender domains during phishing email investigation.


### Query 04 – Suspicious Email Subject Detection

**SPL Query:**

```spl
source="phishing_email_dataset (1).csv"
| rex field=_raw "^[^,]+,[^,]+,[^,]+,[^,]+,(?<Subject>[^,]+),"
| search Subject="*urgent*" OR Subject="*verify*" OR Subject="*password*" OR Subject="*blocked*" OR Subject="*invoice*" OR Subject="*gift cards*"
| table Subject
```

**Purpose:**

This query extracts email subjects and searches for suspicious keywords such as urgent, verify, password, blocked, invoice, and gift cards. It helps identify potentially suspicious emails that may require further phishing investigation.


### Query 06 – Phishing Email Risk Score Analysis

**SPL Query:**

```spl
source="phishing_email_dataset (1).csv"
| rex field=_raw "^(?<Email_ID>[^,]+),(?<Timestamp>[^,]+),(?<Sender>[^,]+),(?<Receiver>[^,]+),(?<Subject>[^,]+),(?<URL>[^,]+),(?<Attachment>[^,]+),(?<Priority>[^,]+),(?<Analyst_Notes>.*)$"
| eval Suspicious_Subject=if(match(lower(Subject),"urgent|verify|password|blocked|invoice|gift cards"),1,0)
| eval Suspicious_Attachment=if(match(lower(Attachment),"\.html$|\.zip$"),1,0)
| eval Suspicious_Domain=if(match(Sender,"\.test$"),1,0)
| eval Risk_Score=Suspicious_Subject+Suspicious_Attachment+Suspicious_Domain
| where Risk_Score>=1
| table Email_ID Sender Subject URL Attachment Risk_Score
| sort -Risk_Score
```

**Purpose:**

This query identifies potentially suspicious emails by checking suspicious subject keywords, email attachments, and sender domains. It assigns a risk score based on these indicators, filters emails with a risk score of 1 or higher, and displays the results in descending order of risk score.


### Query 07 – HTML Attachment Detection

**SPL Query:**

```spl
source="phishing_email_dataset (1).csv"
| rex field=_raw "^[^,]+,[^,]+,[^,]+,[^,]+,[^,]+,[^,]+,(?<Attachment>[^,]+),"
| search Attachment="*.html"
| table Attachment
```

**Purpose:**

This query extracts attachment names from email records and searches for files with the `.html` extension. It displays the matching attachments in a table to help identify potentially suspicious HTML files during phishing email investigation.

### Query 09 – Phishing Email Investigation and Recommended Action

**SPL Query:**

```spl
source="phishing_email_dataset (1).csv"
| rex field=_raw "^(?<Email_ID>[^,]+),(?<Timestamp>[^,]+),(?<Sender>[^,]+),(?<Receiver>[^,]+),(?<Subject>[^,]+),(?<URL>[^,]+),(?<Attachment>[^,]+),(?<Priority>[^,]+),(?<Analyst_Notes>.*)$"
| search Email_ID="E010"
| eval Verdict="Suspected Phishing - Possible BEC"
| eval Recommended_Action="Verify sender, analyze attachment safely, escalate"
| table Email_ID Sender Subject Attachment Priority Verdict Recommended_Action
```

**Purpose:**

This query investigates a specific email using its Email ID (E010). It assigns an investigation verdict, adds recommended security actions, and displays important email details in a structured table. It helps document phishing investigation findings and recommended response actions.

