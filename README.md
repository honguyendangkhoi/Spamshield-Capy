 <div align="center">

<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&size=24&duration=3000&pause=1000&color=00F7FF&center=true&vCenter=true&width=700&lines=SpamShield+AI;Secure+Email+Gateway;AI-Powered+Spam+%26+Scam+Detection" />

<br/>

**Next-Generation AI-Powered Secure Email Gateway**

Protecting inboxes with Machine Learning, Threat Intelligence, and AWS Serverless Architecture.

<br/>

![AWS](https://img.shields.io/badge/AWS-Serverless-FF9900?style=for-the-badge&logo=amazonaws&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.9-3776AB?style=for-the-badge&logo=python&logoColor=white)
![AI](https://img.shields.io/badge/AI-PhoBERT%20%7C%20FastText-0466C8?style=for-the-badge)
![Llama 3.1](https://img.shields.io/badge/LLM-Llama_3.1-8A2BE2?style=for-the-badge&logo=meta&logoColor=white)
![Status](https://img.shields.io/badge/Status-Active_Development-28A745?style=for-the-badge)

</div>

---

## 🛡️ Overview

**SpamShield AI** is a Vietnamese-language spam and phishing detection system built on AWS Serverless Architecture. It combines deep learning models (PhoBERT) and traditional machine learning (FastText) with a Teacher-Student mechanism powered by Groq Llama 3.1 to continuously improve classification accuracy over time.

---

## 🏗️ System Architecture

The project follows an **Event-Driven Architecture**, organized into four main subsystems:

| Layer | Components | Responsibilities |
|---|---|---|
| **Frontend** | Chrome Extension (Manifest V3) | User interface, email extraction, and displaying classification results |
| **Auth** | Amazon Cognito (User Pool) | User registration, login, password recovery, and Google OAuth |
| **API Gateway** | Amazon API Gateway | Single entry point, routing requests to the appropriate Lambda functions |
| **Orchestration** | Lambda (submit/poll/shutdown/intel) | Job orchestration and state management |
| **AI Engine** | SageMaker + Groq Llama 3.1 | AI inference (PhoBERT/FastText) and Teacher evaluation |

---

## ✨ Key Features

### 1. Three-Class Email Classification (Ham / Spam / Scam)

- **Ham:** Legitimate and safe emails, including real transactions and work-related correspondence.
- **Spam:** Unsolicited advertisements, marketing campaigns, promotions, and newsletters.
- **Scam:** Fraudulent emails, bank impersonation, OTP/password requests, and fake prize notifications.

### 2. Teacher-Student Mechanism (Active Learning)

- **Student (PhoBERT):** Performs fast inference and provides preliminary classification results (1–2 seconds).
- **Teacher (Groq Llama 3.1):** Re-evaluates emails with low confidence scores.
- **Disagreement Handling:** When the two models disagree, the email is stored in a Retrain Pool for future PhoBERT fine-tuning, reducing the need for manual labeling.

### 3. Seven-Layer Defense Matrix

| Layer | Technology | Purpose |
|---|---|---|
| 1. Header Forensics | DMARC/SPF, Received chain | Detect email spoofing |
| 2. Domain Impersonation | eTLD+1, WHOIS | Detect lookalike domains (vcb.com.vn.evil.net) |
| 3. Polyglot Malware | Magic Bytes (hex header) | Detect malicious attachments |
| 4. Threat Intelligence | Abuse.ch URLhaus | Check URLs against known blacklists |
| 5. Adversarial Text | Leet-speak, zero-width characters | Normalize obfuscated Vietnamese text (t4i kh04n → tài khoản) |
| 6. DNS Security | SPF/DMARC lookup | Verify the sending domain's email security configuration |
| 7. Whitelist/Blacklist | DynamoDB cache | Reduce unnecessary AI calls for known domains |

### 4. Cost Optimization (FinOps)

| Mechanism | Description |
|---|---|
| **Serverless** | Lambda, API Gateway, and DynamoDB incur costs based on usage |
| **SageMaker Serverless** | Automatically scales down to zero when there is no traffic |
| **DynamoDB TTL** | Automatically deletes expired data after 1 hour (jobs) / 7 days (cache) |
| **Reputation Cache** | Caches familiar domains to reduce expensive AI API calls |
| **Lambda Shutdown** | One-click removal of all SageMaker resources to prevent unnecessary charges |

---

## 🔐 Authentication (Amazon Cognito)

The extension uses **Amazon Cognito User Pool** for account management, supporting email/password registration and login, as well as Google Sign-In through the Hosted UI (OAuth).

**Configuration:**

| Parameter | Value |
|---|---|
| User Pool ID | `ap-southeast-1_sRoVGnuUR` |
| App Client ID | `2f5dtlrjh5qp6ltvf4q7nqru6k` |
| Domain | `ap-southeast-1srovgnuur.auth.ap-southeast-1.amazoncognito.com` |
| Region | `ap-southeast-1` |
| Sign-in options | Username + Email (email configured as an alias) |
| Required Auth Flow | `ALLOW_USER_PASSWORD_AUTH` (App client → Authentication flows) |

**Important Technical Notes:**

- Usernames are randomly generated during registration in the format `user_<uuid>`. The email address is stored as a **user attribute (alias)**, not the original username.
- Email/password authentication directly calls the **Cognito Identity Provider API** (`InitiateAuth` with `AuthFlow=USER_PASSWORD_AUTH`). It does **not** use the Hosted UI `/oauth2/token` endpoint, which supports `authorization_code`, `client_credentials`, and `refresh_token`, but does not support the `password` grant.
- Google Sign-In uses the Hosted UI (`/oauth2/authorize` with `identity_provider=Google`) through `chrome.identity.launchWebAuthFlow`.
- Authentication tokens (`IdToken`, `AccessToken`, `RefreshToken`) are stored in `chrome.storage.local`.

For detailed debugging and fixes related to the authentication module, refer to `HANDOFF.md`.

---

## 🛠️ Tech Stack

### Cloud Infrastructure (AWS)

- **Compute:** AWS Lambda (submit/poll/worker/shutdown/intel)
- **API:** Amazon API Gateway
- **Auth:** Amazon Cognito (User Pool + Hosted UI)
- **Queue:** Amazon SQS (`spamshield-queue`)
- **Database:** Amazon DynamoDB (jobs, reputation, threat-intel, retrain-pool)
- **Storage:** Amazon S3 (FastText model, 230MB)
- **AI:** Amazon SageMaker (PhoBERT + FastText endpoints)

### Machine Learning

| Model | Framework | Purpose |
|---|---|---|
| **FastText** | fasttext | Standard mode — fast, lightweight, CPU-based inference |
| **PhoBERT** | PyTorch, Transformers | Pro mode — Vietnamese contextual understanding |
| **Groq Llama 3.1** | Groq API | Teacher — evaluates complex email cases |

### Frontend

- **Extension:** Chrome Manifest V3
- **Language:** JavaScript (`background.js`, `popup.js`, `login.js`)
- **DOM Extraction:** `chrome.scripting.executeScript()`

---

## 📊 Performance

| Model | Precision | Recall | F1-score | Train / Val / Test |
|---|---|---|---|---|
| **FastText** | 0.9191 | 0.9191 | 0.9191 | 2.864 / – / 717 |
| **PhoBERT** | – | – | 0.9655 | 3.755 / 1.073 / 537 |

---

## 🔄 Workflow

```text
1. User clicks "Scan" in the extension
   ↓
2. background.js extracts email content from the Gmail DOM
   ↓
3. Sends an API request to API Gateway → /submit-job → lambda_submit_job.py
   ↓
4. lambda_submit_job.py:
   - Generates a job_id (UUID)
   - Writes a new record to DynamoDB (status = pending)
   - Pushes the job to SQS
   - Returns the job_id to the extension
   ↓
5. Extension starts polling → /poll-job every 3 seconds
   ↓
6. lambda_worker.py retrieves the job from SQS:
   - Standard: FastText inference on SageMaker
   - Pro: PhoBERT inference on SageMaker + Groq Llama 3.1
   - Compares Student vs. Teacher → stores disagreements for retraining
   - Applies rule engine checks (DMARC, WHOIS, threat intelligence)
   - Updates DynamoDB (status = done)
   ↓
7. lambda_poll_job.py detects status = done → returns the result
   ↓
8. Extension displays the classification result in popup.html
```

---

## ⚙️ Installation & Deployment

### Prerequisites

- AWS Account (IAM permissions for S3, SageMaker, DynamoDB, Lambda, API Gateway, SQS, and Cognito)
- Groq API Key
- Chromium-based browser (Chrome/Edge/Brave)

### Environment Variables (Lambda Worker)

```bash
GROQ_API_KEY="your_groq_api_key_here"
```

### Backend Deployment

1. Upload the source code to the Lambda functions.
2. Create SageMaker endpoints (FastText + PhoBERT).
3. Create DynamoDB tables: `spamshield-jobs`, `spamshield-reputation`, `spamshield-threat-intel`, `spamshield-retrain-pool`.
4. Create the SQS queue: `spamshield-queue`.
5. Create a Cognito User Pool, enable `ALLOW_USER_PASSWORD_AUTH` for the App Client, and configure Google as an Identity Provider (if Google Sign-In is required).
6. Configure API Gateway routes:
   - `POST /submit-job` → lambda_submit
   - `GET /poll-job` → lambda_poll
   - `POST /shutdown` → lambda_shutdown

### Extension Installation

1. Open `chrome://extensions/`.
2. Enable **Developer mode**.
3. Click **Load unpacked** and select the extension directory.

---

## 📁 Project Structure

| File | Description |
|---|---|
| `code_fasttext.txt` | Train FastText on Kaggle and deploy it to SageMaker |
| `code_vibert.txt` | Train PhoBERT on Kaggle and deploy it to SageMaker |
| `lambda_submit_job.py` | Receives emails, generates job_id, writes to the database, and pushes jobs to SQS |
| `lambda_poll_job.py` | Checks job status in DynamoDB |
| `lambda_worker.py` | Retrieves jobs from SQS, invokes SageMaker + Groq, and updates the database |
| `lambda_shutdown.py` | Removes SageMaker resources and shuts down the worker |
| `spam_shield_intel_sync.py` | Syncs malicious URLs from Abuse.ch into DynamoDB |
| `background.js` | Extension service worker |
| `popup.html` / `popup.js` | Extension UI for displaying scan results |
| `login.html` / `login.js` | Extension UI for Cognito login and registration |
| `env.js` | `COGNITO_CONFIG` configuration (domain, appClientId, region) |

---

## 🙏 Acknowledgments

- [PhoBERT](https://huggingface.co/vinai/phobert-base-v2) by VinAI
- [FastText](https://fasttext.cc/) by Facebook AI Research
- [Groq Llama 3.1](https://groq.com/) by Groq
- [Abuse.ch URLhaus](https://urlhaus.abuse.ch/) for threat intelligence
