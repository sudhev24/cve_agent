import streamlit as st
import pandas as pd
from datetime import datetime

# Page configuration
st.set_page_config(
    page_title="CVE Agent - Home",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)


# Custom CSS for styling
st.markdown("""
    <style>
    .main-header {
        background: linear-gradient(135deg, #0891b2 0%, #06b6d4 100%);
        padding: 40px;
        border-radius: 15px;
        margin-bottom: 30px;
        box-shadow: 0 4px 6px rgba(0, 0, 0, 0.1);
    }
    .main-header h1 {
        color: white;
        margin: 0;
        font-size: 42px;
        font-weight: 700;
    }
    .main-header p {
        color: #e0f2f7;
        margin: 10px 0 0 0;
        font-size: 18px;
    }
    .feature-card {
        background: white;
        border: 2px solid #0891b2;
        border-radius: 12px;
        padding: 25px;
        margin: 15px 0;
        box-shadow: 0 2px 4px rgba(0, 0, 0, 0.05);
        transition: transform 0.2s;
    }
    .feature-card:hover {
        transform: translateY(-2px);
        box-shadow: 0 4px 8px rgba(0, 0, 0, 0.1);
    }
    .feature-icon {
        font-size: 48px;
        margin-bottom: 15px;
    }
    .feature-title {
        color: #0891b2;
        font-size: 24px;
        font-weight: 600;
        margin-bottom: 10px;
    }
    .feature-description {
        color: #64748b;
        font-size: 16px;
        line-height: 1.6;
    }
    </style>
""", unsafe_allow_html=True)

# Header
st.markdown("""
    <div class="main-header">
        <h1>🛡️ CVE Agent</h1>
        <p>Comprehensive Security Vulnerability Analysis and Intelligence Platform</p>
    </div>
""", unsafe_allow_html=True)

# Welcome message
st.markdown("## Welcome to CVE Agent")
st.markdown("""
This platform provides powerful tools for security vulnerability analysis, 
CVE intelligence, and penetration testing document analysis.
""")

st.divider()

# Features section
st.markdown("## 🚀 Features")

col1, col2 = st.columns(2)

with col1:
    st.markdown("""
    <div class="feature-card">
        <div class="feature-icon">🔍</div>
        <div class="feature-title">CVE Search</div>
        <div class="feature-description">
            Search and analyze CVE vulnerabilities with detailed information from:
            <ul>
                <li>Cisco PSIRT (CVR data)</li>
                <li>NVD Database</li>
                <li>Cisco Bug API (verified releases)</li>
            </ul>
            Get comprehensive bug details, verified releases, and security metrics.
        </div>
    </div>
    """, unsafe_allow_html=True)

with col2:
    st.markdown("""
    <div class="feature-card">
        <div class="feature-icon">📄</div>
        <div class="feature-title">Penetration Test Document Analyser</div>
        <div class="feature-description">
            Upload and analyze penetration testing documents to:
            <ul>
                <li>Extract security findings</li>
                <li>Identify vulnerabilities</li>
                <li>Generate comprehensive reports</li>
            </ul>
            Streamline your security assessment workflow.
        </div>
    </div>
    """, unsafe_allow_html=True)

st.divider()

# Quick stats
st.markdown("## 📊 Platform Capabilities")

metric_col1, metric_col2, metric_col3, metric_col4 = st.columns(4)

with metric_col1:
    st.metric("Data Sources", "3", help="Cisco PSIRT, NVD, Cisco Bug API")

with metric_col2:
    st.metric("Cache TTL", "3600s", help="Aggressive caching for performance")

with metric_col3:
    st.metric("Pagination", "5-100", help="Flexible items per page")

with metric_col4:
    st.metric("API Status", "✓ Active", help="Bug API connectivity")

st.divider()

# Getting started
st.markdown("## 🎯 Getting Started")

st.markdown("""
1. **CVE Search**: Use the sidebar to navigate to the CVE Search page to search for vulnerabilities
2. **Penetration Test Analyser**: Upload your penetration test documents for analysis
3. **Configure**: Set up your API credentials in the `.env` file for full functionality

### Navigation
Use the **sidebar on the left** to navigate between different tools:
- 🔍 **CVE Search** - Search and analyze CVE vulnerabilities
- 📄 **Penetration Test Document Analyser** - Analyze security assessment documents
""")

st.divider()

# Additional information
st.markdown("## 📚 Resources")

col1, col2 = st.columns(2)

with col1:
    st.markdown("""
    ### External Links
    - [NVD Database](https://nvd.nist.gov/)
    - [CVE Details](https://www.cvedetails.com/)
    - [MITRE CVE](https://cve.mitre.org/)
    - [Cisco Security Advisories](https://sec.cloudapps.cisco.com/security/center/publicationListing.x)
    """)

with col2:
    st.markdown("""
    ### Quick Tips
    - Use the CVE Search to find detailed vulnerability information
    - Upload penetration test reports in PDF, TXT, or XML format
    - Check the cache TTL settings for optimal performance
    - Configure API credentials for full Cisco Bug API access
    """)

# Footer
st.divider()
st.markdown("""
    <div style="text-align: center; color: #6b7280; padding: 20px;">
        <p>CVE Agent - Security Vulnerability Analysis Platform</p>
        <p style="font-size: 12px;">© 2024 All rights reserved</p>
    </div>
""", unsafe_allow_html=True)
