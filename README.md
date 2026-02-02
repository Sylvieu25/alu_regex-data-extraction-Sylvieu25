# Regex-Based Data Extraction & Secure Validation

## Overview
This project is a Python program that extracts structured data from raw text using regex patterns.  
It validates inputs, removes unsafe/malicious content, and masks sensitive information such as credit card numbers.  

## Features
- Extracts emails, phone numbers, credit card numbers, time, URLs, hashtags, and HTML tags.  
- Masks credit card numbers: `4111 1111 1111 1111` → `4111 **** **** 1111`  
- Filters unsafe input (e.g., `<script>`, `javascript:`)  
- Handles realistic variations in formats, including Rwandan phone numbers.  

## Usage
1. Place your input text in `sample_input.txt`.  
2. Run the Python program:

```bash
python extraction.py
