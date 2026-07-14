# 🔐 Password Strength Analyzer

An intelligent Password Strength Analyzer that evaluates password security using modern cybersecurity metrics and provides actionable recommendations to create stronger passwords.

## 📌 Features

- ✅ Real-time password strength analysis
- ✅ Entropy calculation
- ✅ Password crack time estimation
- ✅ Strength meter with visual indicators
- ✅ Checks for:
  - Password length
  - Uppercase letters
  - Lowercase letters
  - Numbers
  - Special characters
  - Sequential characters
  - Repeated characters
  - Common passwords
- ✅ Security recommendations
- ✅ Secure password generator
- ✅ Interactive dashboard
- ✅ Responsive user interface

---

## 🚀 Technologies Used

### Frontend
- HTML5
- CSS3
- JavaScript
- Vite

### Backend
- Python
- FastAPI

### Libraries
- Uvicorn
- Pydantic

---

## 📂 Project Structure

```
password-strength-analyzer/
│
├── backend/
│   ├── analyzer.py
│   ├── breach_checker.py
│   ├── main.py
│   └── requirements.txt
│
├── frontend/
│   ├── index.html
│   ├── style.css
│   ├── script.js
│   └── assets/
│
├── screenshots/
│
├── README.md
└── LICENSE
```

---

## ⚙️ Installation

### Clone Repository

```bash
git clone https://github.com/MADASIKURUVADAMODAR/password-strength-analyzer---myproject-.git
```

### Navigate

```bash
cd password-strength-analyzer---myproject-
```

### Install Backend Dependencies

```bash
pip install -r requirements.txt
```

### Start Backend

```bash
uvicorn main:app --reload
```

Backend runs at

```
http://127.0.0.1:8000
```

### Start Frontend

```bash
npm install
npm run dev
```

Frontend runs locally using Vite.

---

## 🔍 Password Analysis Parameters

The analyzer evaluates passwords based on:

- Password Length
- Character Diversity
- Entropy
- Uppercase Characters
- Lowercase Characters
- Numeric Characters
- Special Characters
- Sequential Patterns
- Keyboard Patterns
- Repeated Characters
- Dictionary/Common Password Detection
- Estimated Crack Time

---

## 📊 Strength Levels

| Score | Strength |
|--------|----------|
| 0-20 | Very Weak |
| 21-40 | Weak |
| 41-60 | Moderate |
| 61-80 | Strong |
| 81-100 | Very Strong |

---

## 💡 Recommendations

The application provides personalized recommendations such as:

- Increase password length
- Add uppercase letters
- Add lowercase letters
- Include numbers
- Use special symbols
- Avoid predictable sequences
- Avoid repeated characters
- Avoid common passwords

---

## 🔒 Security Concepts Used

- Password Entropy
- Brute Force Resistance
- Dictionary Attack Prevention
- Pattern Detection
- Password Complexity Analysis
- Secure Password Generation

---

## 🎯 Future Enhancements

- Have I Been Pwned API Integration
- Multi-language Support
- Password History Analysis
- Dark Web Leak Detection
- AI-based Password Suggestions
- User Authentication
- Password Vault Integration

---

## 👨‍💻 Author

**Madasi Kuruva Damodar**

B.Tech Computer Science & Engineering (Internet of Things)

GitHub:
https://github.com/MADASIKURUVADAMODAR

---

## ⭐ If you found this project useful

Give this repository a ⭐ on GitHub!