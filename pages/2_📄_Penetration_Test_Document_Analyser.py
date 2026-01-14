"""
Penetration Test Document Analyser with LLM
Upload and analyze penetration testing documents using AI-powered analysis
Modified to include Product dropdown and CDETS bug details integration
"""

import streamlit as st
import pandas as pd
from datetime import datetime
import os
import sys
from pathlib import Path
import re
#New
import sqlite3
import json
import logging
from urllib.parse import quote

#Helper Function(new)
# ==================== HELPER FUNCTIONS FOR CVR INTEGRATION ====================

def get_db_connection():
    """Get SQLite connection for CVR cache"""
    # Use project root directory (same as CVE Search)
    project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    DB_PATH = os.path.join(project_root, 'cvr_cache.db')
    logging.info(f"CVR DB path: {DB_PATH}")
    conn = sqlite3.connect(DB_PATH)
    conn.execute('''CREATE TABLE IF NOT EXISTS cvr_cache (
        cve_id TEXT,
        product_name TEXT,
        response_json TEXT,
        fetched_at TEXT,
        PRIMARY KEY (cve_id, product_name)
    )''')
    conn.commit()
    return conn

def save_cvr_response_to_db(cve_id, product_name, response_json, fetched_at):
    """Save CVR response to SQLite database"""
    try:
        logging.info(f"Attempting to save CVR response for {cve_id} / {product_name}")
        conn = get_db_connection()
        conn.execute(
            'REPLACE INTO cvr_cache (cve_id, product_name, response_json, fetched_at) VALUES (?, ?, ?, ?)',
            (cve_id, product_name, response_json, fetched_at)
        )
        conn.commit()
        conn.close()
        logging.info(f"✅ CVR response saved to DB for {cve_id} / {product_name}")
        return True
    except Exception as e:
        logging.error(f"❌ Error saving CVR to DB: {e}", exc_info=True)
        return False

def load_cvr_response_from_db(cve_id, product_name):
    """Load CVR response from SQLite database"""
    try:
        logging.info(f"Attempting to load CVR response for {cve_id} / {product_name}")
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute('SELECT response_json FROM cvr_cache WHERE cve_id=? AND product_name=?', (cve_id, product_name))
        row = cur.fetchone()
        conn.close()
        if row:
            logging.info(f"✅ CVR response loaded from DB for {cve_id} / {product_name}")
            return json.loads(row[0])
        else:
            logging.info(f"No cached CVR response found for {cve_id} / {product_name}")
        return None
    except Exception as e:
        logging.error(f"❌ Error loading CVR from DB: {e}", exc_info=True)
        return None

def extract_bug_ids_from_cvr(cvr_data):
    """
    Extract bug IDs from CVR API response (current_state field)
    
    Args:
        cvr_data: CVR API response dictionary
    
    Returns:
        Set of bug IDs found in the CVR response
    """
    bug_ids = set()
    
    if not cvr_data or not isinstance(cvr_data, dict):
        return bug_ids
    
    # Get current_state array
    current_state = cvr_data.get('current_state', [])
    
    if not isinstance(current_state, list):
        return bug_ids
    
    # Extract bug IDs from each platform entry
    for entry in current_state:
        if not isinstance(entry, dict):
            continue
        
        # Try multiple fields: all_public > public_defects > all_defects
        bug_list = entry.get('all_public') or entry.get('public_defects') or entry.get('all_defects') or []
        
        if isinstance(bug_list, list):
            bug_ids.update(bug_list)
        elif isinstance(bug_list, str):
            bug_ids.add(bug_list)
    
    return bug_ids

def fetch_cvr_data_for_cve(cve_id, product_name, use_cache=True):
    """
    Fetch CVR data for a CVE ID and product name
    
    Args:
        cve_id: CVE identifier (e.g., CVE-2023-44487)
        product_name: Cisco product name
        use_cache: Whether to use cached data if available
    
    Returns:
        CVR data dictionary or None if not found
    """
    from modules.cve_fetcher import CVEFetcher
    
    cve_id = cve_id.upper()
    
    # Try cache first
    if use_cache:
        cached_cvr = load_cvr_response_from_db(cve_id, product_name)
        if cached_cvr:
            logging.info(f"✅ Loaded CVR data from cache for {cve_id}")
            return cached_cvr
    
    # Fetch from API
    try:
        fetcher = CVEFetcher()
        encoded_product = quote(product_name)
        endpoint = f"disposition-data/{cve_id}/?cvr_software_name={encoded_product}"
        
        logging.info(f"Fetching CVR data for {cve_id} / {product_name}")
        cvr_data = fetcher.fetch_cve_data(endpoint)
        
        if cvr_data is None:
            logging.warning(f"⚠️ CVE data not found in CVR for {cve_id}")
            return None
        
        # Save to cache
        save_cvr_response_to_db(
            cve_id,
            product_name,
            json.dumps(cvr_data),
            datetime.utcnow().isoformat()
        )
        
        return cvr_data
    
    except Exception as e:
        logging.error(f"Error fetching CVR data for {cve_id}: {e}")
        return None

# Add modules to path
sys.path.append(str(Path(__file__).parent.parent))

from modules.pdf_analyser import PDFAnalyser, extract_security_findings
from modules.product_fetcher import get_product_fetcher
from modules.bug_fetcher import BugDetailsFetcher
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

# Page configuration
st.set_page_config(
    page_title="Penetration Test Analyser",
    page_icon="📄",
    layout="wide"
)

# Initialize session state
if 'analyser' not in st.session_state:
    st.session_state.analyser = None
if 'document_processed' not in st.session_state:
    st.session_state.document_processed = False
if 'document_metadata' not in st.session_state:
    st.session_state.document_metadata = {}
if 'summary' not in st.session_state:
    st.session_state.summary = None
if 'insights' not in st.session_state:
    st.session_state.insights = None
if 'chat_messages' not in st.session_state:
    st.session_state.chat_messages = []
if 'selected_product' not in st.session_state:
    st.session_state.selected_product = ""
if 'bug_details' not in st.session_state:
    st.session_state.bug_details = {}

# Custom CSS with Cisco Color Palette
st.markdown("""
    <style>
    /* Cisco Color Palette:
       - Cisco Blue: #049FD9
       - Dark Blue: #005073
       - Cisco Green: #6CC04A
       - Cisco Orange: #F58220
       - Cisco Red: #ED1C24
       - Light Gray: #F5F5F5
       - Medium Gray: #DCDCDC
    */
    
    .main-header {
        background: linear-gradient(135deg, #005073 0%, #049FD9 100%);
        padding: 20px;
        border-radius: 10px;
        margin-bottom: 30px;
        color: white;
        box-shadow: 0 4px 6px rgba(4, 159, 217, 0.2);
    }
    .upload-box {
        border: 2px dashed #049FD9;
        border-radius: 10px;
        padding: 40px;
        text-align: center;
        background-color: #E8F6FC;
        margin: 20px 0;
        transition: border-color 0.2s, background-color 0.2s;
    }
    .upload-box:hover {
        border-color: #005073;
        background-color: #D6F0FC;
    }
    .analysis-section {
        background-color: #F5F5F5;
        padding: 20px;
        border-radius: 10px;
        margin: 15px 0;
        border-left: 4px solid #049FD9;
        box-shadow: 0 2px 4px rgba(0, 80, 115, 0.1);
    }
    .finding-card {
        background: white;
        padding: 15px;
        border-radius: 8px;
        margin: 10px 0;
        box-shadow: 0 2px 4px rgba(0, 80, 115, 0.1);
        border-left: 3px solid #049FD9;
        transition: transform 0.2s, box-shadow 0.2s;
    }
    .finding-card:hover {
        transform: translateY(-2px);
        box-shadow: 0 4px 8px rgba(4, 159, 217, 0.2);
    }
    .severity-critical {
        color: #ED1C24;
        font-weight: bold;
        background-color: #FEE8E7;
        padding: 4px 8px;
        border-radius: 4px;
        border: 1px solid #ED1C24;
    }
    .severity-high {
        color: #F58220;
        font-weight: bold;
        background-color: #FFF4E6;
        padding: 4px 8px;
        border-radius: 4px;
        border: 1px solid #F58220;
    }
    .severity-medium {
        color: #D4A017;
        font-weight: bold;
        background-color: #FFFBEB;
        padding: 4px 8px;
        border-radius: 4px;
        border: 1px solid #D4A017;
    }
    .severity-low {
        color: #6CC04A;
        font-weight: bold;
        background-color: #E8F5E1;
        padding: 4px 8px;
        border-radius: 4px;
        border: 1px solid #6CC04A;
    }
    .chat-message {
        background: white;
        padding: 15px;
        border-radius: 8px;
        margin: 10px 0;
        border-left: 4px solid #049FD9;
        box-shadow: 0 2px 4px rgba(0, 80, 115, 0.1);
    }
    .user-message {
        background: #E8F6FC;
        border-left-color: #005073;
    }
    .assistant-message {
        background: #f0fdf4;
        border-left-color: #10b981;
    }
    .insight-card {
        background: #fef3c7;
        padding: 15px;
        border-radius: 8px;
        margin: 10px 0;
        border-left: 4px solid #f59e0b;
    }
    .metric-card {
        background: white;
        padding: 20px;
        border-radius: 10px;
        text-align: center;
        border: 2px solid #0891b2;
    }
    .stButton>button {
        width: 100%;
    }
    .bug-card {
        border: 2px solid #049FD9;
        border-radius: 8px;
        padding: 20px;
        margin: 10px 0;
        background-color: #E8F6FC;
        box-shadow: 0 2px 4px rgba(0, 80, 115, 0.1);
        transition: transform 0.2s, box-shadow 0.2s;
    }
    .bug-card:hover {
        transform: translateY(-2px);
        box-shadow: 0 4px 8px rgba(4, 159, 217, 0.2);
    }
    </style>
""", unsafe_allow_html=True)

# Header
st.markdown("""
    <div class="main-header">
        <h1>📄 Penetration Test Document Analyser</h1>
        <p>Upload and analyze security assessment documents</p>
    </div>
""", unsafe_allow_html=True)

# Initialize Bug Details Fetcher
@st.cache_resource
def init_bug_fetcher():
    """Initialize Bug API client with caching"""
    try:
        fetcher = BugDetailsFetcher()
        return fetcher, fetcher.enabled
    except Exception as e:
        st.warning(f"⚠️ Bug API initialization: {e}")
        return None, False

bug_fetcher, bug_api_enabled = init_bug_fetcher()

# Fetch product list with caching
@st.cache_data(ttl=3600, show_spinner=False)
def fetch_product_list():
    """Fetch list of Cisco products from API with caching (1 hour TTL)"""
    try:
        product_fetcher = get_product_fetcher()
        products = product_fetcher.get_all_products()
        return products
    except Exception as e:
        # Return fallback list
        try:
            product_fetcher = get_product_fetcher()
            return product_fetcher._get_fallback_products()
        except:
            return []

# Sidebar configuration
with st.sidebar:
    st.markdown("### ⚙️ Configuration")
    
    # Check backend configuration
    use_azure = all([
        os.getenv("AZURE_TOKEN_URL"),
        os.getenv("AZURE_CLIENT_ID"),
        os.getenv("AZURE_CLIENT_SECRET"),
        os.getenv("OPEN_AI_MODEL"),
        os.getenv("AZURE_ENDPOINT"),
        os.getenv("OPEN_AI_API_VERSION"),
        os.getenv("APP_KEY")
    ])
    
    if use_azure:
        st.success("✅ Azure OpenAI configured")
        st.info(f"🤖 Model: {os.getenv('OPEN_AI_MODEL', 'N/A')}")
    elif os.getenv("OPENAI_API_KEY"):
        st.success("✅ OpenAI API configured")
    else:
        st.error("❌ No AI configuration found")
        st.warning("Please configure Azure OpenAI or OpenAI API in .env file")
    
    # Bug API Status
    st.divider()
    if bug_api_enabled:
        st.success("✅ Bug API: Connected")
    else:
        st.warning("⚠️ Bug API: Offline")
    
    st.divider()
    
    st.markdown("### 📊 Document Stats")
    if st.session_state.document_processed:
        meta = st.session_state.document_metadata
        st.metric("Pages", meta.get('num_pages', 'N/A'))
        st.metric("File Size", f"{meta.get('filesize', 0) / 1024:.1f} KB")
    else:
        st.info("No document loaded")
    
    st.divider()
    
    if st.session_state.document_processed:
        if st.button("🔄 Reset & Upload New"):
            st.session_state.analyser = None
            st.session_state.document_processed = False
            st.session_state.document_metadata = {}
            st.session_state.summary = None
            st.session_state.insights = None
            st.session_state.chat_messages = []
            st.session_state.selected_product = ""
            st.session_state.bug_details = {}
            st.rerun()

# Main content
st.markdown("## 📤 Upload Document")

# Product dropdown (added before file upload)
with st.spinner("Loading products..."):
    product_list = fetch_product_list()

if not product_list:
    st.warning("⚠️ Unable to load product list. Using fallback list.")
    product_list = [
        "Cisco IOS XE Software",
        "Cisco Catalyst SD-WAN",
        "Cisco Application Policy Infrastructure Controller (APIC)"
    ]

# Product selection
col_prod1, col_prod2 = st.columns([3, 1])
with col_prod1:
    selected_product = st.selectbox(
        "Product Name *",
        options=[""] + product_list,
        index=0 if not st.session_state.selected_product else product_list.index(st.session_state.selected_product) + 1 if st.session_state.selected_product in product_list else 0,
        help="Select the Cisco product or software name",
        format_func=lambda x: "-- Select a product --" if x == "" else x,
        key="product_selector"
    )
    
    if selected_product:
        st.session_state.selected_product = selected_product

with col_prod2:
    custom_product = st.text_input(
        "Or enter custom",
        placeholder="Custom Product",
        help="Enter a custom product name"
    )

if custom_product:
    st.session_state.selected_product = custom_product

st.markdown("""
Upload your penetration test reports for AI-powered analysis and interactive chat.
**Supported formats:** PDF, TXT, XML
""")

# File uploader
uploaded_file = st.file_uploader(
    "Choose a file",
    type=['pdf', 'txt', 'xml'],
    help="Upload penetration test reports in PDF, TXT, or XML format",
    disabled=st.session_state.document_processed
)

if uploaded_file is not None and not st.session_state.document_processed:
    if not st.session_state.selected_product:
        st.error("⚠️ Please select a product name before uploading the document.")
        st.stop()
    
    # Check if backend AI is configured
    use_azure = all([
        os.getenv("AZURE_TOKEN_URL"),
        os.getenv("AZURE_CLIENT_ID"),
        os.getenv("AZURE_CLIENT_SECRET"),
        os.getenv("OPEN_AI_MODEL"),
        os.getenv("AZURE_ENDPOINT"),
        os.getenv("OPEN_AI_API_VERSION"),
        os.getenv("APP_KEY")
    ])
    
    if not use_azure and not os.getenv("OPENAI_API_KEY"):
        st.error("⚠️ No AI configuration found. Please configure Azure OpenAI or OpenAI API in .env file.")
        st.stop()
    
    try:
        with st.spinner("📄 Processing document..."):
            # Initialize analyser (will auto-detect Azure or OpenAI from env)
            st.session_state.analyser = PDFAnalyser()
            
            # Extract text from PDF
            progress_bar = st.progress(0)
            st.info("📄 Extracting text from PDF...")
            progress_bar.progress(30)
            
            if uploaded_file.type == "application/pdf":
                text, metadata = st.session_state.analyser.extract_text_from_pdf(uploaded_file)
            else:
                # For TXT and XML files
                text = uploaded_file.read().decode('utf-8')
                metadata = {
                    'filename': uploaded_file.name,
                    'filesize': uploaded_file.size,
                    'num_pages': 1,
                    'extraction_time': datetime.now().isoformat()
                }
                st.session_state.analyser.document_text = text
                st.session_state.analyser.metadata = metadata
            
            st.session_state.document_metadata = metadata
            progress_bar.progress(50)
            
            # Generate summary (no vector store needed - direct context)
            st.info("🔍 Generating AI summary...")
            st.session_state.summary = st.session_state.analyser.generate_summary()
            progress_bar.progress(60)
            
            # Extract insights
            st.info("🔍 Extracting key insights...")
            st.session_state.insights = st.session_state.analyser.extract_key_insights()
            progress_bar.progress(70)
            
            # Extract security findings using regex
            # security_findings = extract_security_findings(text)
            # st.session_state.document_metadata['security_findings'] = security_findings
            
            # # Extract CVE IDs from the document
            # cve_pattern = r'CVE-\d{4}-\d{4,}'
            # cve_ids = re.findall(cve_pattern, text, re.IGNORECASE)
            # cve_ids = list(set(cve_ids))  # Remove duplicates
            
            # # Extract Bug IDs (CSCxx format) from the document - more flexible patterns
            # # Pattern 1: CSCxx##### (standard format)
            # bug_pattern1 = r'\bCSC[a-zA-Z]{2}\d{5}\b'
            # # Pattern 2: CSC followed by any alphanumeric (more permissive)
            # bug_pattern2 = r'\bCSC[a-zA-Z0-9]{7}\b'
            # # Pattern 3: Just CSC + letters + numbers (most permissive)
            # bug_pattern3 = r'\bCSC[a-zA-Z]+\d+\b'
            
            # bug_ids_1 = re.findall(bug_pattern1, text, re.IGNORECASE)
            # bug_ids_2 = re.findall(bug_pattern2, text, re.IGNORECASE)
            # bug_ids_3 = re.findall(bug_pattern3, text, re.IGNORECASE)
            
            # # Combine and normalize
            # all_bug_ids = set()
            # for bug_id in bug_ids_1 + bug_ids_2 + bug_ids_3:
            #     # Normalize to uppercase
            #     normalized = bug_id.upper()
            #     # Only add if it looks valid (CSC + 2 letters + 5 digits or similar)
            #     if len(normalized) >= 8 and normalized.startswith('CSC'):
            #         all_bug_ids.add(normalized)
            
            # bug_ids = list(all_bug_ids)
            
            # # Log what was found for debugging
            # import logging
            # logging.info(f"Extracted {len(cve_ids)} CVE IDs: {cve_ids}")
            # logging.info(f"Extracted {len(bug_ids)} Bug IDs: {bug_ids}")
            
            # # Fetch bug details for Bug IDs if Bug API is enabled
            # if bug_api_enabled and bug_ids and st.session_state.selected_product:
            #     st.info(f"🔍 Fetching bug details for {len(bug_ids)} Bug ID(s) from CDETS...")
            #     progress_bar.progress(80)
                
            #     bug_details_map = {}
                
            #     # Fetch all bug details at once (more efficient)
            #     bug_details_dict = bug_fetcher.get_bug_details(bug_ids)
                
            #     for bug_id in bug_ids:
            #         try:
            #             if bug_id in bug_details_dict and bug_details_dict[bug_id] is not None:
            #                 bug_detail = bug_details_dict[bug_id]
                            
            #                 # Get comprehensive bug summary
            #                 bug_summary = bug_fetcher.get_bug_summary(bug_id)
                            
            #                 # Find associated CVEs from the extracted list
            #                 associated_cves = []
            #                 # Look for CVEs near this bug ID in the text (within 500 chars)
            #                 bug_pos = text.upper().find(bug_id.upper())
            #                 if bug_pos != -1:
            #                     context = text[max(0, bug_pos-250):min(len(text), bug_pos+250)]
            #                     associated_cves = re.findall(cve_pattern, context, re.IGNORECASE)
                            
            #                 bug_details_map[bug_id] = {
            #                     'summary': bug_summary,
            #                     'product': st.session_state.selected_product,
            #                     'associated_cves': list(set(associated_cves)),
            #                     'detail': bug_detail
            #                 }
            #         except Exception as e:
            #             print(f"Error fetching bug {bug_id}: {e}")
            #             continue
                
            #     st.session_state.bug_details = bug_details_map
                
            #     # Also store CVE IDs for reference
            #     st.session_state.document_metadata['extracted_bug_ids'] = bug_ids
            #     st.session_state.document_metadata['extracted_cve_ids'] = cve_ids


        #New               
             # Extract security findings using regex
            security_findings = extract_security_findings(text)
            st.session_state.document_metadata['security_findings'] = security_findings
            
            # ==================== CVR-BASED BUG FETCHING (LIKE CVE SEARCH) ====================
            # Extract CVE IDs from the document
            cve_pattern = r'CVE-\d{4}-\d{4,}'
            cve_ids = re.findall(cve_pattern, text, re.IGNORECASE)
            cve_ids = list(set(cve_ids))  # Remove duplicates
            
            logging.info(f"📋 Extracted {len(cve_ids)} CVE IDs from document: {cve_ids}")
            
            # Fetch bug details from CVR API (like CVE Search)
            if bug_api_enabled and cve_ids and st.session_state.selected_product:
                st.info(f"🔍 Fetching bug details for {len(cve_ids)} CVE(s) from CVR API...")
                progress_bar.progress(75)
                
                bug_details_map = {}
                all_bug_ids_from_cvr = {}  # Map CVE -> list of bug IDs
                
                # For each CVE, fetch CVR data to get bug IDs
                for idx, cve_id in enumerate(cve_ids):
                    try:
                        # Normalize CVE ID
                        cve_id = cve_id.upper()
                        
                        # Update progress
                        cve_progress = 75 + (idx / len(cve_ids)) * 10
                        progress_bar.progress(int(cve_progress))
                        
                        # Fetch CVR data (with caching)
                        cvr_data = fetch_cvr_data_for_cve(cve_id, st.session_state.selected_product)
                        
                        if cvr_data is None:
                            logging.warning(f"⚠️ No CVR data for {cve_id}")
                            continue
                        
                        # Extract bug IDs from CVR response
                        bug_ids_for_cve = extract_bug_ids_from_cvr(cvr_data)
                        
                        if bug_ids_for_cve:
                            all_bug_ids_from_cvr[cve_id] = list(bug_ids_for_cve)
                            logging.info(f"✅ Found {len(bug_ids_for_cve)} bug(s) for {cve_id}: {bug_ids_for_cve}")
                        else:
                            logging.warning(f"⚠️ No bug IDs found in CVR for {cve_id}")
                    
                    except Exception as e:
                        logging.error(f"❌ Error processing CVE {cve_id}: {e}")
                        continue
                
                # Flatten all bug IDs
                all_bug_ids = set()
                for bug_list in all_bug_ids_from_cvr.values():
                    all_bug_ids.update(bug_list)
                
                all_bug_ids = list(all_bug_ids)
                
                logging.info(f"📦 Total unique bug IDs from CVR API: {len(all_bug_ids)}")
                
                # Fetch bug details from CDETS for all bug IDs
                if all_bug_ids:
                    st.info(f"📥 Fetching detailed bug information for {len(all_bug_ids)} bug(s) from CDETS...")
                    progress_bar.progress(85)
                    
                    try:
                        # Fetch all bug details at once (more efficient)
                        bug_details_dict = bug_fetcher.get_bug_details(all_bug_ids)
                        
                        # Process each bug
                        for bug_id in all_bug_ids:
                            if bug_id in bug_details_dict and bug_details_dict[bug_id] is not None:
                                bug_detail = bug_details_dict[bug_id]
                                
                                # Get comprehensive bug summary
                                bug_summary = bug_fetcher.get_bug_summary(bug_id)
                                
                                # Find which CVE(s) this bug is associated with
                                associated_cves = []
                                for cve_id, bug_list in all_bug_ids_from_cvr.items():
                                    if bug_id in bug_list:
                                        associated_cves.append(cve_id)
                                
                                bug_details_map[bug_id] = {
                                    'summary': bug_summary,
                                    'product': st.session_state.selected_product,
                                    'associated_cves': list(set(associated_cves)),
                                    'detail': bug_detail,
                                    'source': 'CVR API'  # Mark source as CVR API
                                }
                            else:
                                logging.warning(f"⚠️ Bug {bug_id} not found in CDETS or returned None")
                        
                        st.session_state.bug_details = bug_details_map
                        
                        # Store metadata
                        st.session_state.document_metadata['extracted_cve_ids'] = cve_ids
                        st.session_state.document_metadata['extracted_bug_ids'] = all_bug_ids
                        st.session_state.document_metadata['cve_to_bugs_map'] = all_bug_ids_from_cvr
                        
                        logging.info(f"✅ Successfully fetched details for {len(bug_details_map)} bug(s)")
                        
                        if len(bug_details_map) > 0:
                            st.success(f"✅ Found {len(bug_details_map)} bug(s) from CVR API for {len(cve_ids)} CVE(s)")
                        else:
                            st.warning(f"⚠️ No bug details available for the {len(all_bug_ids)} bug(s) found in CVR")
                    
                    except Exception as e:
                        logging.error(f"❌ Error fetching bug details from CDETS: {e}")
                        st.warning(f"⚠️ Error fetching bug details: {e}")
                else:
                    logging.warning("⚠️ No bug IDs found in CVR API responses")
                    st.warning(f"ℹ️ No bug IDs found in CVR API for the {len(cve_ids)} CVE(s) and product '{st.session_state.selected_product}'")
                    
                    # Store empty results
                    st.session_state.bug_details = {}
                    st.session_state.document_metadata['extracted_cve_ids'] = cve_ids
                    st.session_state.document_metadata['extracted_bug_ids'] = []
            else:
                logging.info("ℹ️ Skipping bug details fetch - conditions not met")
                if not bug_api_enabled:
                    logging.warning("⚠️ Bug API not enabled")
                if not cve_ids:
                    logging.warning("⚠️ No CVE IDs found in document")
                if not st.session_state.selected_product:
                    logging.warning("⚠️ No product selected")
            progress_bar.progress(100)
            st.session_state.document_processed = True
            
            st.success("✅ Document processed successfully!")
            st.rerun()
            
    except Exception as e:
        st.error(f"❌ Error processing document: {str(e)}")
        st.exception(e)

if st.session_state.document_processed:
    # Display file info
    st.success("✅ Document loaded and ready for analysis!")
    
    with st.expander("📋 Document Details", expanded=False):
        meta = st.session_state.document_metadata
        
        col1, col2, col3 = st.columns(3)
        with col1:
            st.metric("Filename", meta.get('filename', 'N/A'))
            st.metric("Pages", meta.get('num_pages', 'N/A'))
        with col2:
            st.metric("File Size", f"{meta.get('filesize', 0) / 1024:.2f} KB")
            st.metric("Format", meta.get('filename', '').split('.')[-1].upper())
        with col3:
            findings = meta.get('security_findings', {})
            st.metric("CVEs Found", len(findings.get('cves_found', [])))
            st.metric("Product", st.session_state.selected_product)
        
        if meta.get('title') and meta.get('title') != 'Unknown':
            st.write(f"**Title:** {meta.get('title')}")
        if meta.get('author') and meta.get('author') != 'Unknown':
            st.write(f"**Author:** {meta.get('author')}")
    
    st.divider()
    
    # Tabs for different views (added Project Bug Details tab)
    tab1, tab2, tab3, tab4, tab5 = st.tabs([
        "🔍 AI Summary",
        "💡 Key Insights", 
        "💬 Chat with Document",
        "🔒 Security Findings",
        "🐛 Project Bug Details from CDETS"
    ])
    
    with tab1:
        st.markdown("## 🔍 AI-Generated Summary")
        
        if st.session_state.summary and not st.session_state.summary.get('error'):
            summary_data = st.session_state.summary
            
            # Display summary
            st.markdown(summary_data['summary'])
            
            st.divider()
            
            # Display severity breakdown if available
            if summary_data.get('severity_counts'):
                st.markdown("### 📊 Severity Breakdown")
                severity_counts = summary_data['severity_counts']
                
                col1, col2, col3, col4 = st.columns(4)
                with col1:
                    st.metric("Critical", severity_counts.get('critical', 0), 
                             delta=None, delta_color="inverse")
                with col2:
                    st.metric("High", severity_counts.get('high', 0))
                with col3:
                    st.metric("Medium", severity_counts.get('medium', 0))
                with col4:
                    st.metric("Low", severity_counts.get('low', 0))
            
            st.caption(f"Generated: {summary_data.get('generated_at', 'N/A')} | "
                      f"Tokens: {summary_data.get('token_count', 'N/A')}")
            
            # Download summary
            if st.button("💾 Download Summary"):
                summary_text = summary_data['summary']
                st.download_button(
                    label="Download as Text",
                    data=summary_text,
                    file_name=f"summary_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt",
                    mime="text/plain"
                )
        else:
            st.warning("Summary generation failed or is not available.")
    
    with tab2:
        st.markdown("## 💡 Key Insights")
        
        if st.session_state.insights and 'error' not in st.session_state.insights:
            insights = st.session_state.insights
            
            # Display insights (simplified structure - just the markdown text)
            if 'insights' in insights:
                st.markdown(insights['insights'])
                st.caption(f"Generated: {insights.get('generated_at', 'N/A')}")
        else:
            st.warning("Key insights extraction failed or is not available.")
    
    with tab3:
        st.markdown("## 💬 Chat with Your Document")
        st.markdown("Ask questions about the document to get specific information, insights, or clarifications.")
        
        # Display chat history
        for idx, message in enumerate(st.session_state.chat_messages):
            if message['role'] == 'user':
                st.markdown(f"""
                    <div class="chat-message user-message">
                        <strong>You:</strong> {message['content']}
                    </div>
                """, unsafe_allow_html=True)
            else:
                st.markdown(f"""
                    <div class="chat-message assistant-message">
                        <strong>🤖 AI:</strong> {message['content']}
                    </div>
                """, unsafe_allow_html=True)
        
        # Suggested questions
        if not st.session_state.chat_messages:
            st.markdown("### 💭 Suggested Questions")
            suggestions = [
                "What are the most critical vulnerabilities found?",
                "Summarize the main security risks",
                "What are the recommended remediation actions?",
                "Which systems are most vulnerable?",
                "What is the overall security posture?"
            ]
            
            cols = st.columns(2)
            for idx, suggestion in enumerate(suggestions):
                with cols[idx % 2]:
                    if st.button(suggestion, key=f"suggestion_{idx}"):
                        # Process suggestion
                        with st.spinner("🤔 Thinking..."):
                            response = st.session_state.analyser.chat(suggestion)
                            
                            st.session_state.chat_messages.append({
                                'role': 'user',
                                'content': suggestion
                            })
                            st.session_state.chat_messages.append({
                                'role': 'assistant',
                                'content': response['answer']
                            })
                            st.rerun()
        
        # Chat input
        st.divider()
        user_question = st.text_area(
            "Ask a question:",
            placeholder="E.g., What are the critical findings in this report?",
            key="user_question",
            height=100
        )
        
        col1, col2 = st.columns([3, 1])
        with col1:
            ask_button = st.button("🚀 Ask Question", type="primary", use_container_width=True)
        with col2:
            clear_button = st.button("🗑️ Clear Chat", use_container_width=True)
        
        if clear_button:
            st.session_state.chat_messages = []
            st.rerun()
        
        if ask_button and user_question:
            with st.spinner("🤔 Analyzing your question..."):
                response = st.session_state.analyser.chat(user_question)
                
                if not response.get('error'):
                    st.session_state.chat_messages.append({
                        'role': 'user',
                        'content': user_question
                    })
                    st.session_state.chat_messages.append({
                        'role': 'assistant',
                        'content': response['answer']
                    })
                    st.rerun()
                else:
                    st.error(f"Error: {response['answer']}")
    
    with tab4:
        st.markdown("## 🔒 Security Findings")
        
        findings = st.session_state.document_metadata.get('security_findings', {})
        
        col1, col2 = st.columns(2)
        
        with col1:
            st.markdown("### 🆔 CVE References")
            if findings.get('cves_found'):
                for cve in findings['cves_found']:
                    st.markdown(f"""
                        <div class="finding-card">
                            <strong>{cve}</strong>
                            <a href="https://nvd.nist.gov/vuln/detail/{cve}" target="_blank">
                                View on NVD →
                            </a>
                        </div>
                    """, unsafe_allow_html=True)
            else:
                st.info("No CVE references found in the document.")
        
        with col2:
            st.markdown("### 📊 CVSS Scores")
            if findings.get('cvss_scores'):
                scores_df = pd.DataFrame({
                    'CVSS Score': findings['cvss_scores']
                })
                st.dataframe(scores_df, use_container_width=True)
                
                # Show average
                avg_score = sum(float(s) for s in findings['cvss_scores']) / len(findings['cvss_scores'])
                st.metric("Average CVSS Score", f"{avg_score:.1f}")
            else:
                st.info("No CVSS scores found in the document.")
    
    with tab5:
        st.markdown("## 🐛 Project Bug Details from CDETS Database")
        st.markdown(f"**Product:** {st.session_state.selected_product}")
        
        if not bug_api_enabled:
            st.warning("⚠️ Bug API is not enabled. Please configure CDETS API credentials.")
            with st.expander("ℹ️ How to enable Bug API"):
                st.markdown("""
                1. Install required package: `pip install cdetspy`
                2. Configure CDETS credentials in `.env` file:
                   ```
                   CDETS_TOKEN_URL=https://cdetsng.cisco.com/wsapi/LTS/api
                   CDETS_CLIENT_ID=your_client_id
                   CDETS_CLIENT_SECRET=your_client_secret
                   ```
                3. Restart the application
                """)
        elif not st.session_state.bug_details:
            st.warning("⚠️ No bug details found.")
            
            # Show what was extracted
            findings = st.session_state.document_metadata.get('security_findings', {})
            extracted_bugs = st.session_state.document_metadata.get('extracted_bug_ids', [])
            extracted_cves = st.session_state.document_metadata.get('extracted_cve_ids', [])
            
            # Create debug section
            with st.expander("🔍 Debug Information - What was found?", expanded=True):
                col1, col2 = st.columns(2)
                
                with col1:
                    st.markdown("### CVEs Found")
                    if extracted_cves or findings.get('cves_found'):
                        cves_to_show = extracted_cves or findings.get('cves_found', [])
                        st.success(f"Found {len(cves_to_show)} CVE(s)")
                        for cve in cves_to_show:
                            st.code(cve)
                    else:
                        st.info("No CVEs found in document")
                
                with col2:
                    st.markdown("### Bug IDs Found")
                    if extracted_bugs:
                        st.success(f"Found {len(extracted_bugs)} Bug ID(s)")
                        for bug in extracted_bugs:
                            st.code(bug)
                    else:
                        st.error("No Bug IDs found in document")
            
            st.divider()
            
            # Provide guidance
            st.markdown("### 💡 How to resolve this:")
            
            if not extracted_bugs:
                st.info("""
                **Bug IDs not found in the document.**
                
                The PDF analyser looks for Bug IDs in these formats:
                - `CSCab12345` (standard: CSC + 2 letters + 5 digits)
                - `CSCvw98765` 
                - `CSCxy12345`
                
                **Options:**
                1. ✅ Make sure your PDF contains Bug IDs in CSCxx##### format
                2. ✅ Check if the PDF text extraction is working correctly
                3. ✅ Manually enter Bug IDs below to fetch details
                """)
                
                # Manual Bug ID input
                st.markdown("#### 🔧 Manual Bug ID Entry")
                manual_bug_input = st.text_area(
                    "Enter Bug IDs (one per line)",
                    placeholder="CSCab12345\nCSCvw98765\nCSCxy12345",
                    height=100
                )
                
                if st.button("🔍 Fetch Bug Details", type="primary"):
                    if manual_bug_input:
                        manual_bugs = [b.strip().upper() for b in manual_bug_input.split('\n') if b.strip()]
                        
                        with st.spinner(f"Fetching details for {len(manual_bugs)} Bug ID(s)..."):
                            bug_details_map = {}
                            bug_details_dict = bug_fetcher.get_bug_details(manual_bugs)
                            
                            for bug_id in manual_bugs:
                                if bug_id in bug_details_dict and bug_details_dict[bug_id] is not None:
                                    bug_summary = bug_fetcher.get_bug_summary(bug_id)
                                    bug_details_map[bug_id] = {
                                        'summary': bug_summary,
                                        'product': st.session_state.selected_product,
                                        'associated_cves': [],
                                        'detail': bug_details_dict[bug_id]
                                    }
                            
                            if bug_details_map:
                                st.session_state.bug_details = bug_details_map
                                st.success(f"✅ Fetched details for {len(bug_details_map)} Bug ID(s)!")
                                st.rerun()
                            else:
                                st.error("❌ Could not fetch details for any of the provided Bug IDs")
            else:
                st.error("""
                **Bug IDs were found but details could not be fetched.**
                
                Possible reasons:
                - ❌ Bug IDs may not exist in CDETS database
                - ❌ API credentials may be incorrect
                - ❌ Network/connectivity issues
                - ❌ Bug IDs may be private/restricted
                
                **Extracted Bug IDs:**
                """)
                st.code(", ".join(extracted_bugs))
                
                # Retry button
                if st.button("🔄 Retry Fetching Bug Details"):
                    with st.spinner("Retrying..."):
                        bug_details_map = {}
                        bug_details_dict = bug_fetcher.get_bug_details(extracted_bugs)
                        
                        for bug_id in extracted_bugs:
                            if bug_id in bug_details_dict and bug_details_dict[bug_id] is not None:
                                bug_summary = bug_fetcher.get_bug_summary(bug_id)
                                bug_details_map[bug_id] = {
                                    'summary': bug_summary,
                                    'product': st.session_state.selected_product,
                                    'associated_cves': [],
                                    'detail': bug_details_dict[bug_id]
                                }
                        
                        if bug_details_map:
                            st.session_state.bug_details = bug_details_map
                            st.success(f"✅ Successfully fetched {len(bug_details_map)} Bug(s)!")
                            st.rerun()
                        else:
                            st.error("Still unable to fetch bug details. Please check API credentials and Bug IDs.")
        else:
            st.success(f"✅ Found bug details for {len(st.session_state.bug_details)} Bug ID(s)")
            
            # Display summary metrics
            col1, col2, col3 = st.columns(3)
            with col1:
                st.metric("Total Bugs", len(st.session_state.bug_details))
            with col2:
                extracted_cves = st.session_state.document_metadata.get('extracted_cve_ids', [])
                st.metric("CVEs Found", len(extracted_cves))
            with col3:
                extracted_bugs = st.session_state.document_metadata.get('extracted_bug_ids', [])
                st.metric("Bug IDs Found", len(extracted_bugs))
            
            st.divider()
            
            # ==================== BUG INFORMATION TABLE (Same as CVE Search) ====================
            st.markdown("### 📊 Bug Information Table")
            
            # Prepare table data
            table_data = []
            
            for bug_id, bug_info in st.session_state.bug_details.items():
                bug_summary = bug_info.get('summary', {})
                bug_detail = bug_info.get('detail', {})
                associated_cves = bug_info.get('associated_cves', [])
                
                # Get status
                status = bug_summary.get('status', 'N/A')
                if status == 'N/A':
                    status = bug_detail.get('Status-desc', bug_detail.get('Status', 'N/A'))
                
                # Get severity
                severity = bug_summary.get('severity', 'N/A')
                if severity == 'N/A':
                    severity = bug_detail.get('Severity', bug_detail.get('SIR', 'N/A'))
                
                # Get verified/fixed releases
                verified_releases = bug_summary.get('verified_releases', [])
                if not verified_releases:
                    # Try to extract from detail
                    verified_field = bug_detail.get('Verified-release', bug_detail.get('Known-fixed-releases', {}))
                    if isinstance(verified_field, dict) and 'content' in verified_field:
                        content = verified_field['content']
                        if isinstance(content, list):
                            verified_releases = [item.get('value', str(item)) if isinstance(item, dict) else str(item) for item in content]
                        elif isinstance(content, str):
                            verified_releases = [content]
                
                # Get product
                product = st.session_state.selected_product
                
                # Create row
                table_data.append({
                    'Bug ID': bug_id,
                    'Platform': product,
                    'Associated CVEs': ', '.join(associated_cves) if associated_cves else 'N/A',
                    'Status': status,
                    'Severity': severity,
                    'Fixed Version': ', '.join(verified_releases) if verified_releases else 'N/A'
                })
            
            # Display table using HTML with Cisco styling (same as CVE Search)
            html_table = """
            <style>
                .cisco-table {
                    width: 100%;
                    border-collapse: collapse;
                    box-shadow: 0 2px 8px rgba(0,0,0,0.1);
                    border-radius: 8px;
                    overflow: hidden;
                    font-family: 'CiscoSans', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
                }
                .cisco-table thead tr {
                    background: linear-gradient(135deg, #005073 0%, #049FD9 100%);
                    color: white;
                    text-transform: uppercase;
                    font-size: 12px;
                    font-weight: 600;
                    letter-spacing: 0.5px;
                }
                .cisco-table th {
                    padding: 14px 12px;
                    text-align: left;
                    border-right: 1px solid rgba(255,255,255,0.1);
                }
                .cisco-table th:last-child {
                    border-right: none;
                }
                .cisco-table tbody tr {
                    border-bottom: 1px solid #DCDCDC;
                    transition: background-color 0.2s ease;
                }
                .cisco-table tbody tr:nth-child(even) {
                    background-color: #F5F5F5;
                }
                .cisco-table tbody tr:hover {
                    background-color: #E8F6FC;
                    cursor: pointer;
                }
                .cisco-table td {
                    padding: 12px;
                    color: #333;
                    font-size: 13px;
                    vertical-align: top;
                }
                .cisco-table a {
                    color: #049FD9;
                    text-decoration: none;
                    font-weight: 500;
                    transition: color 0.2s ease;
                }
                .cisco-table a:hover {
                    color: #005073;
                    text-decoration: underline;
                }
                .status-badge {
                    padding: 4px 8px;
                    border-radius: 4px;
                    font-size: 11px;
                    font-weight: 600;
                    display: inline-block;
                }
                .severity-badge {
                    padding: 4px 8px;
                    border-radius: 4px;
                    font-size: 11px;
                    font-weight: 600;
                    display: inline-block;
                }
                .version-chip {
                    background-color: #E8FCE8;
                    color: #2D5C2D;
                    padding: 2px 8px;
                    border-radius: 12px;
                    font-size: 11px;
                    display: inline-block;
                    margin: 2px;
                }
            </style>
            <div style='overflow-x: auto;'>
                <table class='cisco-table'>
                    <thead>
                        <tr>
                            <th>🐛 Bug ID</th>
                            <th>📦 Platform</th>
                            <th>🆔 Associated CVEs</th>
                            <th>📊 Status</th>
                            <th>⚠️ Severity</th>
                            <th>✅ Fixed Version</th>
                        </tr>
                    </thead>
                    <tbody>
            """
            
            for row in table_data:
                html_table += "<tr>"
                
                # Bug ID with link
                bug_id = row['Bug ID']
                bug_url = f"https://cdetsng.cisco.com/summary/#/defect/{bug_id}"
                html_table += f"<td><a href='{bug_url}' target='_blank'><strong>{bug_id}</strong></a></td>"
                
                # Platform
                html_table += f"<td>{row['Platform']}</td>"
                
                # Associated CVEs with links
                cves = row['Associated CVEs']
                if cves and cves != 'N/A':
                    cve_list = [c.strip() for c in cves.split(',')]
                    cve_links = []
                    for cve in cve_list:
                        cve_url = f"https://nvd.nist.gov/vuln/detail/{cve}"
                        cve_links.append(f"<a href='{cve_url}' target='_blank'>{cve}</a>")
                    html_table += f"<td>{' '.join(cve_links)}</td>"
                else:
                    html_table += f"<td style='color: #999;'>{cves}</td>"
                
                # Status badge
                status = row['Status']
                if 'fixed' in status.lower() or 'resolved' in status.lower() or 'verified' in status.lower():
                    status_color = "background-color: #6CC04A; color: white;"
                elif 'open' in status.lower():
                    status_color = "background-color: #F58220; color: white;"
                elif status == 'N/A':
                    status_color = "background-color: #DCDCDC; color: #666;"
                else:
                    status_color = "background-color: #049FD9; color: white;"
                html_table += f"<td><span class='status-badge' style='{status_color}'>{status}</span></td>"
                
                # Severity badge
                severity = row['Severity']
                if severity in ['1', 'Critical', 'Sev 1']:
                    sev_color = "background-color: #ED1C24; color: white;"
                elif severity in ['2', 'High', 'Sev 2']:
                    sev_color = "background-color: #F58220; color: white;"
                elif severity in ['3', 'Medium', 'Sev 3']:
                    sev_color = "background-color: #D4A017; color: white;"
                elif severity in ['4', '5', 'Low', 'Sev 4', 'Sev 5']:
                    sev_color = "background-color: #6CC04A; color: white;"
                else:
                    sev_color = "background-color: #DCDCDC; color: #666;"
                html_table += f"<td><span class='severity-badge' style='{sev_color}'>{severity}</span></td>"
                
                # Fixed Version with chips
                fixed_versions = row['Fixed Version']
                if fixed_versions and fixed_versions != 'N/A':
                    fixed_vers_list = [v.strip() for v in fixed_versions.split(',')]
                    if len(fixed_vers_list) <= 5:
                        fixed_html = "".join([f"<span class='version-chip'>{v}</span>" for v in fixed_vers_list])
                    else:
                        # Show first 4 + expandable details
                        first_4_html = "".join([f"<span class='version-chip'>{v}</span>" for v in fixed_vers_list[:4]])
                        all_fixed_html = "".join([f"<span class='version-chip' style='margin: 2px;'>{v}</span>" for v in fixed_vers_list])
                        
                        remaining_count = len(fixed_vers_list) - 4
                        
                        fixed_html = f"""{first_4_html}
                            <details style='display: inline-block; margin-left: 4px;'>
                                <summary style='background-color: #6CC04A; color: white; padding: 2px 8px; border-radius: 12px; font-size: 11px; cursor: pointer; list-style: none; display: inline-block; font-weight: 600;'>
                                    +{remaining_count} more
                                </summary>
                                <div style='margin-top: 10px; padding: 10px; background-color: #F0FFF4; border-radius: 4px; border-left: 3px solid #6CC04A; max-width: 600px;'>
                                    <strong>All {len(fixed_vers_list)} fixed versions:</strong><br/>
                                    <div style='margin-top: 6px; line-height: 1.8;'>
                                        {all_fixed_html}
                                    </div>
                                </div>
                            </details>
                        """
                else:
                    fixed_html = f"<span style='color: #999;'>{fixed_versions}</span>"
                html_table += f"<td>{fixed_html}</td>"
                
                html_table += "</tr>"
            
            html_table += """
                    </tbody>
                </table>
            </div>
            """
            
            st.markdown(html_table, unsafe_allow_html=True)
            
            st.caption(f"Showing {len(table_data)} bug(s) for product: {st.session_state.selected_product}")
            
            st.divider()
            
            # ==================== DETAILED BUG CARDS (Expandable) ====================
            st.markdown("### 🔍 Detailed Bug Information")
            
            for bug_id, bug_info in st.session_state.bug_details.items():
                with st.expander(f"🐛 {bug_id} - Click to view details", expanded=False):
                    bug_summary = bug_info.get('summary', {})
                    associated_cves = bug_info.get('associated_cves', [])
                    
                    # Show associated CVEs if found
                    if associated_cves:
                        st.markdown(f"**Associated CVEs:** {', '.join(associated_cves)}")
                    
                    # Metrics in columns
                    col1, col2, col3, col4 = st.columns(4)
                    with col1:
                        status = bug_summary.get('status', 'N/A')
                        st.metric("Status", status)
                    with col2:
                        severity = bug_summary.get('severity', 'N/A')
                        if severity == 'N/A':
                            severity = bug_info.get('detail', {}).get('Severity', 'N/A')
                        st.metric("Severity", severity)
                    with col3:
                        psirt = bug_summary.get('psirt', 'N/A')
                        if psirt == 'N/A':
                            psirt = bug_info.get('detail', {}).get('PSIRT', 'N/A')
                        st.metric("PSIRT", psirt)
                    with col4:
                        sir = bug_summary.get('sir', 'N/A')
                        if sir == 'N/A':
                            sir = bug_info.get('detail', {}).get('SIR', 'N/A')
                        st.metric("SIR", sir)
                    
                    # Additional information
                    st.markdown(f"**Headline:** {bug_summary.get('headline', 'N/A')}")
                    st.markdown(f"**Product:** {bug_summary.get('product', bug_info.get('product', 'N/A'))}")
                    
                    # Recommended Release
                    recommended = bug_summary.get('recommended_release', 'N/A')
                    if recommended and recommended != 'N/A':
                        st.markdown(f"**Recommended Release:** `{recommended}`")
                    
                    # Verified Releases
                    verified_releases = bug_summary.get('verified_releases', [])
                    if verified_releases and len(verified_releases) > 0:
                        st.markdown("**Verified Releases:**")
                        releases_text = ", ".join([f"`{r}`" for r in verified_releases])
                        st.markdown(releases_text)
                    
                    # Integrated Releases
                    integrated = bug_summary.get('integrated_releases', [])
                    if integrated and len(integrated) > 0:
                        with st.expander("View Integrated Releases"):
                            st.write(integrated)
                    
                    # PSIRT CVEs if available
                    psirt_cves = bug_summary.get('psirt_cves', [])
                    if psirt_cves and len(psirt_cves) > 0:
                        st.markdown(f"**PSIRT CVEs:** {', '.join(psirt_cves)}")
                    
                    # Dates if available
                    col_d1, col_d2 = st.columns(2)
                    with col_d1:
                        opened = bug_summary.get('opened_on', 'N/A')
                        if opened != 'N/A':
                            st.caption(f"Opened: {opened}")
                    with col_d2:
                        resolved = bug_summary.get('resolved_on', 'N/A')
                        if resolved != 'N/A':
                            st.caption(f"Resolved: {resolved}")
                    
                    # Link to CDETS
                    st.markdown(f"[🔗 View in CDETS](https://cdetsng.cisco.com/summary/#/defect/{bug_id})")

elif not st.session_state.document_processed:
    # Upload instructions
    st.markdown("""
        <div class="upload-box">
            <h3>📤 Drag and drop or click to upload</h3>
            <p>Supported formats: PDF, TXT, XML</p>
            <p style="color: #64748b; font-size: 14px; margin-top: 10px;">
                Maximum file size: 200MB
            </p>
        </div>
    """, unsafe_allow_html=True)
    
    # Information section
    st.markdown("## ℹ️ About This Tool")
    
    col1, col2 = st.columns(2)
    
    with col1:
        st.markdown("""
        ### 🚀 AI-Powered Features
        - 📄 **PDF Text Extraction**: Extract text from complex PDFs
        - 🧠 **AI Summary**: Automatic summary generation using GPT
        - 💡 **Key Insights**: Extract critical vulnerabilities and findings
        - 💬 **Chat Interface**: Ask questions about your document
        - 🔒 **Security Analysis**: Identify CVEs, CVSS scores, and risks
        - 📊 **Structured Reports**: Severity breakdown and recommendations
        - 🐛 **CDETS Integration**: Fetch bug details for CVEs with product context
        """)
    
    with col2:
        st.markdown("""
        ### 📋 How It Works
        1. **Select Product** from the dropdown or enter custom product name
        2. **Upload** your penetration test report (PDF/TXT/XML)
        3. **AI Processing** extracts and analyzes the content
        4. **Get Summary** with key findings and severity breakdown
        5. **Chat** with the document to get specific insights
        6. **View Bug Details** from CDETS database for found CVEs
        7. **Export** results for sharing with your team
        
        ### 🔑 Requirements
        - OpenAI API Key or Azure OpenAI (configure in .env)
        - CDETS API credentials (optional, for bug details)
        - Supported file formats: PDF, TXT, XML
        """)
    
    st.divider()