# SOC L1 Practical Project – Phishing Email Investigation Using Splunk SIEM

## 1. Project Overview

This project demonstrates how a SOC Analyst can investigate suspicious phishing emails using Splunk SIEM.

In this project, I created sample phishing email data manually instead of using a pre-built CSV dataset. I ingested the email records into Splunk and performed security investigations using SPL (Search Processing Language).

The main objective of this project is to identify suspicious emails, analyze phishing indicators, assess email risk levels, and understand how a SOC Analyst investigates potential phishing attacks.

## 2. Project Objectives

- Understand how phishing emails work.
- Create sample phishing email records for investigation.
- Ingest email data into Splunk SIEM.
- Identify suspicious email senders and subjects.
- Investigate suspicious URLs and attachments.
- Analyze email risk scores and risk levels.
- Classify suspicious emails based on investigation findings.
- Understand the role of a SOC Analyst in phishing email investigation.

## 3. Tools and Technologies Used

| Tool / Technology | Purpose |
|---|---|
| Splunk Enterprise | SIEM and log investigation |
| SPL | Searching and analyzing email records |
| Windows | Lab environment |
| Sample Email Records | Simulated phishing email data |

## 4. Project Methodology

### Step 1: Creating Sample Phishing Emails

I manually created sample email records containing different phishing scenarios, such as:

- Urgent account verification requests.
- Suspicious payment requests.
- Fake invoice notifications.
- Password reset messages.
- Unusual financial requests.
- Suspicious URLs and email attachments.

### Step 2: Ingesting Email Data into Splunk

I added the created email records into Splunk for investigation and analysis.

### Step 3: Email Investigation

I used SPL queries to investigate email records and examine important fields, including:

- Email_ID
- Sender
- Recipient
- Subject
- URL
- Attachment
- Risk_Score
- Risk_Level
- Investigation_Status

### Step 4: Identifying Phishing Indicators

During the investigation, I analyzed suspicious indicators such as:

- Unusual sender addresses.
- Suspicious email subjects.
- Urgent or threatening language.
- Suspicious URLs.
- Unexpected attachments.
- Unusual financial requests.

### Step 5: Risk Analysis and Classification

I analyzed email risk scores and risk levels to understand which email records required further investigation.

I also used investigation status to organize the investigation results.

## 5. Key Skills Demonstrated

- Splunk SIEM
- SPL (Search Processing Language)
- Phishing Email Analysis
- Security Log Investigation
- Email Threat Detection
- Risk Assessment
- SOC L1 Investigation Workflow
- Basic Threat Analysis

## 6. Role of a SOC Analyst

This project demonstrates the basic responsibilities of a SOC Analyst L1:

1. Monitor security-related data.
2. Identify suspicious activities.
3. Investigate potential phishing emails.
4. Analyze URLs, senders, subjects, and attachments.
5. Assess the risk associated with suspicious emails.
6. Document investigation findings.

## 7. Project Outcome

Through this project, I gained practical experience in using Splunk SIEM to investigate simulated phishing email records.

I learned how to use SPL queries, identify suspicious email characteristics, analyze phishing indicators, and understand the basic phishing investigation workflow followed by a SOC Analyst.


**Project Type:** SOC L1 Practical Project  
**Domain:** Cybersecurity / Security Operations Center  
**SIEM Tool:** Splunk Enterprise  
**Author:** Yogesh Verma
