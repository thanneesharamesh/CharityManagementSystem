<a id="readme-top"></a>
<br />
<div align="center">
  </a>

  <h3 align="center">Charity Management System</h3>

  <p align="center">
    A web-based application designed to support non-profit organizations in managing their charitable activities through a centralized platform. <br />
    <a href="https://github.com/thanneesharamesh/CharityManagementSystem/issues/new?labels=bug&template=bug-report---.md">Report Bug</a>
    &middot;
    <a href="https://github.com/thanneesharamesh/CharityManagementSystem/issues/new?labels=enhancement&template=feature-request---.md">Request Feature</a>
  </p>
</div>


## About The Project
<br/>
<div align="center">
  </a>
</div>

The proposed Charity Management System is a web-based application designed to support non-profit organisations in managing their charitable activities through a centralised platform. The system consists of six main modules, with three modules for organisation administrators and three modules for users. It allows organisations to manage fundraising campaigns, donations, volunteers, beneficiaries and assistance distribution, while users can donate, request aid and register as volunteers.

<p align="right">(<a href="#readme-top">back to top</a>)</p>



### Built With

**Frontend UI Design & Interactivity**
* ![HTML5](https://img.shields.io/badge/html5-%23E34F26.svg?style=for-the-badge&logo=html5&logoColor=white)
* ![CSS](https://img.shields.io/badge/css-%23663399.svg?style=for-the-badge&logo=css&logoColor=white)

**Backend & Database**
* ![Python](https://img.shields.io/badge/python-%233670A0.svg?style=for-the-badge&logo=python&logoColor=ffdd54)
* ![Flask](https://img.shields.io/badge/flask-%23000.svg?style=for-the-badge&logo=flask&logoColor=white)
* ![SQLite](https://img.shields.io/badge/sqlite-%2307405e.svg?style=for-the-badge&logo=sqlite&logoColor=white)

### Authentication Setup

User credentials are managed by Supabase Auth. PostgreSQL stores only application
profile details; it does not store passwords. Configure these values in `.env`:

```env
SUPABASE_URL=https://your-project.supabase.co
SUPABASE_KEY=your-supabase-publishable-or-anon-key
DATABASE_URL=your-postgresql-connection-url
SECRET_KEY=your-flask-secret-key
APP_BASE_URL=http://127.0.0.1:5000
```

Use the Supabase project's publishable (or legacy anon) key, never its
`service_role` key. Install dependencies with `pip install -r requirements.txt`.
Set `APP_BASE_URL` to the public origin where this Flask app is hosted. Add
`<APP_BASE_URL>/reset-password` to the Supabase project's allowed redirect URLs
(for example, `http://127.0.0.1:5000/reset-password` for local development).
Use your HTTPS production origin when deploying.
Running `python app.py` initializes the profile, aid-request, distribution-record,
assistance-history, and assistance-inventory tables, seeds the sample distribution
rows and initial remaining stock, and removes the legacy local password-hash
column. Distribution records and assistance history are stored in separate
PostgreSQL tables; existing distribution rows are backfilled into history.
Creating a distribution creates its `Received` history entry and deducts stock
once in the same transaction. Updating either record form keeps the two tables
aligned, and changing a received record's assistance type or quantity adjusts
inventory by the difference. Aid requests are saved in PostgreSQL with their
requested quantity and are visible only to the signed-in user who submitted them.
Existing profile data is retained.
Existing users must create a Supabase Auth account with the same
email; when email confirmation is enabled, their profile is linked after they
confirm and sign in.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## Roadmap
- [x] UI Draft
- [ ] Database Initialization

[Propose Features](https://github.com/thanneesharamesh/CharityManagementSystem/issues/new?labels=enhancement&template=feature-request---.md)

See the [open issues](https://github.com/thanneesharamesh/CharityManagementSystem/issues) for a full list of proposed features (and known issues).

<p align="right">(<a href="#readme-top">back to top</a>)</p>


(change later, copy pasted from my previous project)*************___________________________________________
## Technical Implementation
POLE combines high-performance mobile development with edge AI and IoT to create a seamless assistive experience.

### Powered by Google Tools
*   **Flutter & Dart**: Cross-platform frontend for high-performance, consistent UI across iOS and Android.
*   **Gemini 1.5 Flash**: Orchestrates real-time image analysis directly on the hardware for lightning-fast obstacle description.
*   **Firebase Ecosystem**:
    *   **Authentication**: Secure user and caregiver login.
    *   **Cloud Firestore**: Real-time synchronization of stick status, GPS logs, and pairing data.
    *   **Firebase Storage**: Secure hosting for the AI-captured environment snapshots.
*   **Google Maps Platform**: Precise real-time tracking and location history visualization for caregivers.

### The Ecosystem
1.  **POLE (Edge AI)**: An **ESP32-S3** captures images which are processed by **Gemini 1.5 Flash** to generate natural language descriptions of the environment.
2.  **Communication (Blynk)**: Uses the Blynk IoT bridge to transmit hardware data (distance, AI descriptions, status) securely to the cloud.
3.  **The Mobile App**: A Flutter-based dashboard that aggregates sensor data, displays the Google Map, and provides real-time notifications and weather updates via **OpenWeather API**.
4.  **Caregiver Sync**: Real-time pairing system allows family members to monitor the user’s safety and location history instantly via Firestore listeners.

## Implementation, Innovation, and Challenges

### Innovation: AI on the Edge
Unlike traditional assistive tools that rely on a phone's camera, POLE brings **Edge AI** directly to the walking stick. By integrating **Gemini 1.5 Flash** with an **ESP32-S3**, we created a device that can "see" and "describe" the environment with human-like detail, providing a revolutionary level of independence for the visually impaired.

### Implementation Strategy
The project follows a modular architecture:
*   **Hardware Layer**: Low-level C++ code managing sensor interrupts and AI image capture.
*   **IoT Bridge**: A secure data tunnel using Blynk to ensure real-time communication without complex server management.
*   **Mobile Layer**: A Flutter app acting as a high-level control center for both the user and their caregiver.
*   **Security First**: Implementation of environment-based configuration for all sensitive API keys (Google Maps, Firebase, Weather).

### Challenges Faced & Overcome
1.  **Memory Constraints**: The ESP32-S3 has limited PSRAM. We optimized the AI image capture and encoding process to ensure high-quality images could be sent to Gemini without crashing the hardware.
2.  **Real-Time Data Sync**: To ensure caregiver tracking was accurate, we implemented a custom polling and Firestore listener system to balance battery life with real-time updates.
3.  **Security in Open Source**: We faced a challenge in keeping our private API keys secure for the hackathon. We overcame this by building a custom `.env` loading logic for our Flutter app and securing our `.gitignore`.

# Contributors
This project was a collaborative effort by the following members:
* **AI integration, ESP32 programming & Testing: Choong Jun Zac [GitHub](https://github.com/ishtardsama)**
* **Electrical Engineering, Prototype Modeling & Testing: Teoh Yue Wen [GitHub](https://github.com/TealApples)**
* **Budget allocation, Finance, Marketing: Jaccob Chin Sing Hung(No Github 😢)**

<p align="right">(<a href="#readme-top">back to top</a>)</p>
