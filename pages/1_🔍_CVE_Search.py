"""
CVE Agent - Streamlit Frontend (Enhanced with Bug Details)
User inputs CVE ID and Product Name to fetch and display CVE data with fixed versions
Version 2.3 - Performance Optimized: Pagination, Lazy Loading & Caching
"""

import streamlit as st
import json
from pathlib import Path
from datetime import datetime
import pandas as pd
import time
import os
from typing import List, Dict
from dotenv import load_dotenv
import logging
import sqlite3

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s %(levelname)s %(message)s',
    handlers=[
        logging.FileHandler("app.log"),
        logging.StreamHandler()
    ]
)


# Load environment variables
load_dotenv()

# Add parent directory to path for imports
import sys
from pathlib import Path
parent_dir = Path(__file__).parent.parent
sys.path.insert(0, str(parent_dir))

# Import custom modules
from modules.cve_fetcher import CVEFetcher
from modules.nvd_summary import fetch_nvd_cve_data, extract_nvd_summary, generate_ai_summary
from modules.bug_fetcher import BugDetailsFetcher
from modules.product_fetcher import get_product_fetcher


# Page configuration
st.set_page_config(
    page_title="CVE Agent - Bug Search",
    page_icon="🛡️",
    layout="wide"
)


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
        margin-bottom: 20px;
        box-shadow: 0 4px 6px rgba(4, 159, 217, 0.2);
    }
    .main-header h1 {
        color: white;
        margin: 0;
        font-size: 28px;
        font-family: 'CiscoSans', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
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
    .status-fixed {
        background-color: #E8F5E1;
        color: #3B7B2F;
        padding: 6px 12px;
        border-radius: 4px;
        font-weight: bold;
        display: inline-block;
        border: 1px solid #6CC04A;
    }
    .status-unfixed {
        background-color: #FEE8E7;
        color: #C41E3A;
        padding: 6px 12px;
        border-radius: 4px;
        font-weight: bold;
        display: inline-block;
        border: 1px solid #ED1C24;
    }
    .bug-id {
        color: #049FD9;
        font-weight: bold;
        font-size: 24px;
        font-family: 'CiscoSans', monospace;
    }
    .ai-summary-card {
        background: linear-gradient(135deg, #005073 0%, #049FD9 100%);
        color: white;
        padding: 20px;
        border-radius: 10px;
        margin-bottom: 20px;
        box-shadow: 0 4px 6px rgba(4, 159, 217, 0.3);
    }
    .bug-detail-card {
        background-color: #F5F5F5;
        border-left: 4px solid #049FD9;
        padding: 15px;
        margin: 10px 0;
        border-radius: 4px;
        box-shadow: 0 2px 4px rgba(0, 80, 115, 0.1);
    }
    
    /* Streamlit button overrides */
    .stButton>button {
        background-color: #049FD9;
        color: white;
        border: none;
        border-radius: 4px;
        padding: 8px 16px;
        font-weight: 500;
        transition: background-color 0.2s;
    }
    .stButton>button:hover {
        background-color: #005073;
    }
    
    /* Sidebar styling */
    [data-testid="stSidebar"] {
        background: linear-gradient(180deg, #F5F5F5 0%, white 100%);
    }
    
    /* Info/Warning/Success boxes */
    .stAlert {
        border-left: 4px solid #049FD9;
    }
    </style>
""", unsafe_allow_html=True)


# Header
st.markdown("""
    <div class="main-header">
        <h1>🛡️ CVE Agent - Bug Search</h1>
        <p style="color: #e0f2f7; margin: 5px 0 0 0;">
            Search CVE vulnerabilities by ID and Product Name with Fixed Version Information
        </p>
    </div>
""", unsafe_allow_html=True)


# Initialize session state
if 'search_results' not in st.session_state:
    st.session_state.search_results = None
if 'search_performed' not in st.session_state:
    st.session_state.search_performed = False
if 'current_page' not in st.session_state:
    st.session_state.current_page = 0
if 'items_per_page' not in st.session_state:
    st.session_state.items_per_page = 10
if 'expanded_bugs' not in st.session_state:
    st.session_state.expanded_bugs = set()


# Initialize Bug Details Fetcher
@st.cache_resource
def init_bug_fetcher():
    """Initialize Bug API client with caching"""
    try:
        fetcher = BugDetailsFetcher()
        return fetcher, fetcher.enabled
    except Exception as e:
        logging.error(f"Bug API initialization: {e}")
        st.warning(f"⚠️ Bug API initialization: {e}")
        return None, False

bug_fetcher, bug_api_enabled = init_bug_fetcher()


# Fetch product list with caching
@st.cache_data(ttl=86400, show_spinner=False)  # Cache for 24 hours
@st.cache_data(ttl=3600, show_spinner=False)
def fetch_product_list():
    """Fetch list of Cisco products from API with caching (1 hour TTL)"""
    try:
        product_fetcher = get_product_fetcher()
        products = product_fetcher.get_all_products()
        logging.info(f"Loaded {len(products)} products from API")
        return products
    except Exception as e:
        logging.error(f"Error fetching products: {e}")
        # Return fallback list
        try:
            product_fetcher = get_product_fetcher()
            return product_fetcher._get_fallback_products()
        except:
            return []


# Helper function to extract platform data from CVR response
def extract_platform_data(response_data):
    """Extract platform, version, disposition, and bug IDs from current_state"""
    platform_data = []

    if not response_data or not isinstance(response_data, dict):
        return platform_data

    if 'current_state' not in response_data:
        return platform_data

    current_state = response_data.get('current_state', [])

    if not isinstance(current_state, list):
        return platform_data

    for entry in current_state:
        if not isinstance(entry, dict):
            continue

        platform_info = {
            'platform': entry.get('cvr_platform_name', 'N/A'),
            'version': entry.get('version', 'N/A'),
            'disposition': entry.get('expanded_disposition', 'N/A'),
            'bug_ids': []
        }

        # Get defects - check multiple fields with fallback
        # Priority: all_public > public_defects > all_defects
        bug_ids = entry.get('all_public') or entry.get('public_defects') or entry.get('all_defects') or []
        if isinstance(bug_ids, list):
            platform_info['bug_ids'] = bug_ids
        elif isinstance(bug_ids, str):
            platform_info['bug_ids'] = [bug_ids]

        platform_data.append(platform_info)

    return platform_data


@st.cache_data(ttl=3600, show_spinner=False)  # Cache for 1 hour, no spinner
def fetch_verified_releases_detailed(bug_ids: List[str]) -> Dict[str, Dict]:
    """
    Fetch detailed fixed version information for bug IDs
    Returns dict with bug_id -> {releases: [], recommended: str, status: str}
    Cached to avoid repeated API calls
    """
    if not bug_api_enabled or not bug_ids or not bug_fetcher:
        return {}

    verified_info = {}

    try:
        # Get all fixed versions for bugs (handles one at a time internally)
        bug_releases = bug_fetcher.get_all_verified_releases_for_bugs(bug_ids)
        bug_details = bug_fetcher.get_bug_details(bug_ids)

        for bug_id in bug_ids:
            releases = bug_releases.get(bug_id, [])
            details = bug_details.get(bug_id, {})
            
            # Check if bug was not found (None value)
            if details is None:
                verified_info[bug_id] = {
                    'releases': [],
                    'recommended': 'Bug not found',
                    'status': 'Not found',
                    'severity': 'N/A'
                }
                continue

            verified_info[bug_id] = {
                'releases': releases,
                'recommended': releases[-1] if releases else 'N/A',
                'status': bug_fetcher.get_status(details) if details else 'N/A',
                'severity': bug_fetcher.get_severity(details) if details else 'N/A'
            }

    except Exception as e:
        logging.error(f"Error fetching fixed versions: {e}")
        st.warning(f"Error fetching fixed versions: {e}")

    return verified_info

def get_db_connection():
    """Get SQLite connection for CVR cache"""
    # Use absolute path to ensure database is created in project root (parent of pages/)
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
    logging.info(f"CVR database connection established and table verified")
    return conn

# Save CVR response to DB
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
        logging.info(f"✓ CVR response saved to DB for {cve_id} / {product_name}")
        return True
    except Exception as e:
        logging.error(f"✗ Error saving CVR to DB: {e}", exc_info=True)
        return False

# Load CVR response from DB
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
            logging.info(f"✓ CVR response loaded from DB for {cve_id} / {product_name}")
            return json.loads(row[0])
        else:
            logging.info(f"No cached CVR response found for {cve_id} / {product_name}")
        return None
    except Exception as e:
        logging.error(f"✗ Error loading CVR from DB: {e}", exc_info=True)
        return None


# Optimized bug summary fetcher with caching
@st.cache_data(ttl=3600, show_spinner=False)
def get_cached_bug_summary(bug_id: str):
    """Get bug summary with aggressive caching to reduce API calls"""
    if not bug_api_enabled or not bug_fetcher:
        return None
    try:
        return bug_fetcher.get_bug_summary(bug_id)
    except Exception as e:
        logging.error(f"Error getting bug summary for {bug_id}: {e}")
        return None


def validate_cve_id(cve_id: str) -> tuple[bool, str]:
    """
    Validate CVE ID format
    
    Args:
        cve_id: CVE identifier string
    
    Returns:
        Tuple of (is_valid, error_message)
    """
    import re
    
    if not cve_id:
        return False, "CVE ID cannot be empty"
    
    # CVE ID format: CVE-YYYY-NNNNN (where YYYY is year and NNNNN is 4+ digits)
    # Examples: CVE-2023-12345, CVE-2023-1234, CVE-2025-123456
    cve_pattern = r'^CVE-\d{4}-\d{4,}$'
    
    if not re.match(cve_pattern, cve_id, re.IGNORECASE):                           
        return False, (
            f"Invalid CVE ID format: '{cve_id}'\n\n"
            "**Expected format:** CVE-YYYY-NNNN\n"
            "- CVE prefix (case-insensitive)\n"
            "- 4-digit year (e.g., 2023, 2024, 2025)\n"
            "- At least 4 digits for the identifier\n\n"
            "**Examples:**\n"
            "- CVE-2023-44487 ✓\n"
            "- CVE-2024-12345 ✓\n"
            "- CVE-2025-20176 ✓"
        )
    
    return True, ""


# Main layout
col1, col2 = st.columns([1, 2])

with col1:
    st.subheader("🔍 Search CVE Database")

    # Fetch product list
    with st.spinner("Loading products..."):
        product_list = fetch_product_list()
    
    if not product_list:
        st.warning("⚠️ Unable to load product list. Using fallback list.")
        product_list = [
            "Cisco IOS XE Software",
            "Cisco Catalyst SD-WAN",
            "Cisco Application Policy Infrastructure Controller (APIC)"
        ]

    # Search form
    with st.form("cve_search_form"):
        # cve_id = st.text_input(
        #     "CVE ID *",
        #     placeholder="e.g., CVE-2023-44487",
        #     help="Enter the CVE identifier"
        # )
        raw_cve_id_input = st.text_input(                                          
            "CVE ID *",
            placeholder="e.g., CVE-2023-44487",
            help="Enter the CVE identifier" # Updated help text
)

        # Product dropdown with search capability
        product_name = st.selectbox(
            "Product Name *",
            options=[""] + product_list,
            index=0,
            help="Select the Cisco product or software name",
            format_func=lambda x: "-- Select a product --" if x == "" else x
        )
        
        # Optional: Add a text input for custom product name
        col_a, col_b = st.columns([3, 1])
        with col_a:
            custom_product = st.text_input(
                "Or enter custom product name",
                placeholder="e.g., Custom Product Name",
                help="Enter a custom product name if not in the list above"
            )
        with col_b:
            st.write("")  # Spacer
            use_custom = st.checkbox("Use custom", value=False, help="Check to use custom product name")

        submitted = st.form_submit_button("🔍 Search CVE", use_container_width=True, type="primary")

        if submitted:
            # Determine which product name to use
            final_product_name = custom_product if use_custom and custom_product else product_name
            # Normalize the CVE ID: remove all spaces and convert to uppercase for consistency
            cve_id = raw_cve_id_input.replace(" ", "").upper()                                          
            
            if not cve_id or not final_product_name:
                st.error("Please enter CVE ID and select/enter a Product Name")
            else:
                # Use the final product name for the search
                product_name = final_product_name
                # Validate CVE ID format
                is_valid, error_message = validate_cve_id(cve_id)
                
                if not is_valid:
                    st.error("❌ Invalid CVE ID Format")
                    st.warning(error_message)
                    st.info("💡 **Tip:** Make sure your CVE ID follows the standard format (e.g., CVE-2023-44487)")
                else:
                    st.session_state.search_performed = True

                    # Progress indicators
                    progress_bar = st.progress(0)
                    status_text = st.empty()

                    try:
                        status_text.text("🔄 Initializing CVE fetcher...")
                        progress_bar.progress(10)

                        # Try to load from DB first
                        cached_cvr = load_cvr_response_from_db(cve_id, product_name)
                        if cached_cvr:
                            cvr_data = cached_cvr
                            status_text.text("✅ Loaded CVR data from cache.")
                            progress_bar.progress(40)
                        else:
                            fetcher = CVEFetcher()
                            # Fetch Cisco CVR data
                            status_text.text("📥 Fetching CVR data from Cisco PSIRT...")
                            progress_bar.progress(30)
                            
                            # Properly URL-encode the product name
                            from urllib.parse import quote
                            encoded_product = quote(product_name)
                            endpoint = f"disposition-data/{cve_id}/?cvr_software_name={encoded_product}"
                            
                            # Log the request details
                            logging.info(f"Making API request:")
                            logging.info(f"  CVE ID: {cve_id}")
                            logging.info(f"  Product Name: {product_name}")
                            logging.info(f"  Encoded Product: {encoded_product}")
                            logging.info(f"  Endpoint: {endpoint}")
                            
                            cvr_data = fetcher.fetch_cve_data(endpoint)
                            if cvr_data is None:
                                st.warning("⚠️ CVE data not found in Cisco PSIRT. The CVE may not be available for this product.")
                                progress_bar.empty()
                                status_text.empty()
                                st.stop()
                            # Print CVR response to terminal (stdout)
                            print("\n===== CVR API Response =====\n", json.dumps(cvr_data, indent=2), flush=True)
                            # Save to DB
                            save_cvr_response_to_db(
                                cve_id,
                                product_name,
                                json.dumps(cvr_data),
                                datetime.utcnow().isoformat()
                            )
                            status_text.text("✅ CVR data saved to cache.")
                            progress_bar.progress(40)

                        # Fetch NVD data
                        status_text.text("📥 Fetching NVD data...")
                        progress_bar.progress(60)

                        nvd_data = fetch_nvd_cve_data(cve_id)

                        if nvd_data is None:
                            st.warning("Failed to fetch NVD data. Proceeding with CVR data only.")
                            nvd_data = {}

                        # Combine data
                        status_text.text("💾 Saving combined data...")
                        progress_bar.progress(80)

                        combined_data = {
                            "cvr_response": cvr_data if cvr_data else {},
                            "nvd_response": nvd_data if nvd_data else {},
                            "metadata": {
                                "fetched_at": datetime.utcnow().isoformat(),
                                "cve_id": cve_id,
                                "product_name": product_name
                            }
                        }

                        # Save to JSON
                        filename = f"{cve_id.replace('-', '_')}_{product_name.replace(' ', '_')}_combined.json"
                        data_folder = Path('data')
                        data_folder.mkdir(exist_ok=True)
                        filepath = data_folder / filename

                        with open(filepath, 'w') as f:
                            json.dump(combined_data, f, indent=2)

                        st.session_state.search_results = {
                            'data': combined_data,
                            'filepath': str(filepath),
                            'cve_id': cve_id,
                            'product_name': product_name
                        }

                        progress_bar.progress(100)
                        status_text.text("✅ Complete!")

                        time.sleep(0.5)
                        progress_bar.empty()
                        status_text.empty()

                        st.success(f"✓ Combined data saved to: {filename}")

                    except TimeoutError:
                        progress_bar.empty()
                        status_text.empty()
                        st.error("⏱️ Request timed out. The API took too long to respond. Please try again later.")
                        with st.expander("🔍 Troubleshooting"):
                            st.info("- Check your internet connection\n- Try again in a few minutes\n- The API server might be experiencing high load")
                    except ConnectionError as ce:
                        logging.error(f"Connection error: {str(ce)}")
                        progress_bar.empty()
                        status_text.empty()
                        st.error(f"🔌 Connection error: Unable to reach the API server")
                        with st.expander("🔍 Details"):
                            st.code(str(ce))
                            st.info("- Check your internet connection\n- Verify VPN settings if required\n- Check if API endpoint is accessible")
                    except json.JSONDecodeError as json_err:
                        logging.error(f"JSON decode error: {str(json_err)}")
                        progress_bar.empty()
                        status_text.empty()
                        st.error("⚠️ API returned invalid data format")
                        with st.expander("🔍 Details"):
                            st.warning("The API returned a response that couldn't be parsed as JSON. This might mean:")
                            st.info("- The CVE or product name doesn't exist in the database\n- The API returned an error page instead of data\n- There's a temporary issue with the API")
                            st.code(f"Error: {json_err}")
                    except Exception as e:
                        error_msg = str(e)
                        logging.error(f"Error fetching CVE data: {error_msg}")
                        progress_bar.empty()
                        status_text.empty()
                        
                        # Provide specific error messages
                        if "Expecting value" in error_msg:
                            st.error("⚠️ API Error: Received empty or invalid response")
                            with st.expander("🔍 What does this mean?"):
                                st.warning("The API returned an empty response or non-JSON content. This usually means:")
                                st.info("""
                                **Possible causes:**
                                - ❌ CVE ID doesn't exist in the Cisco PSIRT database
                                - ❌ Product name is incorrect or not in the database
                                - ❌ API authentication issue
                                - ❌ API server is down or under maintenance
                                
                                **What to try:**
                                1. ✅ Verify the CVE ID is correct (e.g., CVE-2023-44487)
                                2. ✅ Select a product from the dropdown (recommended)
                                3. ✅ Try a different CVE ID that you know exists
                                4. ✅ Check the console/terminal for detailed error messages
                                """)
                        else:
                            st.error(f"❌ Error fetching CVE data: {error_msg}")
                            with st.expander("🔍 Error Details"):
                                st.code(error_msg)
                        
                        st.session_state.search_results = None

    st.divider()

    # Bug API Status
    if bug_api_enabled:
        st.success("✅ Bug API: Connected")
    else:
        st.warning("⚠️ Bug API: Offline")
        with st.expander("ℹ️ Enable Bug API"):
            st.markdown("""
            To enable fixed version information:
            1. Install: `pip install cisco-support python-dotenv`
            2. Get API credentials from [Cisco API Console](https://apiconsole.cisco.com/)
            3. Create `.env` file with:
               ```
               CISCO_API_KEY=your_key
               CISCO_API_SECRET=your_secret
               ```
            4. Restart the app
            """)

    st.divider()

    # Recent searches
    st.subheader("📂 Recent Searches")
    data_folder = Path('data')
    if data_folder.exists():
        json_files = sorted(data_folder.glob('*.json'), key=lambda x: x.stat().st_mtime, reverse=True)

        if json_files:
            for json_file in json_files[:5]:  # Show last 5
                # Load file to extract metadata for button label
                try:
                    with open(json_file, 'r') as f:
                        file_data = json.load(f)
                    
                    # Extract metadata if available
                    metadata = file_data.get('metadata', {})
                    cve_id = metadata.get('cve_id', '')
                    product_name = metadata.get('product_name', '')
                    
                    # Create button label from CVE ID and Product Name
                    if cve_id and product_name:
                        button_label = f"📄 {cve_id} - {product_name}"
                    else:
                        # Fallback to parsing filename if metadata not available
                        parts = json_file.stem.split('_')
                        if len(parts) >= 2:
                            cve_id = f"{parts[0]}-{parts[1]}-{parts[2]}" if len(parts) >= 3 else parts[0]
                            product_name = ' '.join(parts[3:]).replace('_combined', '') if len(parts) > 3 else 'Unknown Product'
                            button_label = f"📄 {cve_id} - {product_name}"
                        else:
                            button_label = f"📄 {json_file.stem}"
                    
                    if st.button(button_label, key=json_file.name, use_container_width=True):
                        st.session_state.search_results = {
                            'data': file_data,
                            'filepath': str(json_file),
                            'cve_id': cve_id if cve_id else json_file.stem.split('_')[0],
                            'product_name': product_name if product_name else ' '.join(json_file.stem.split('_')[1:])
                        }
                        st.rerun()
                except Exception as e:
                    # If file can't be loaded, show filename as fallback
                    if st.button(f"📄 {json_file.stem}", key=json_file.name, use_container_width=True):
                        logging.error(f"Error loading recent search file: {e}")
                        st.error(f"Error loading file: {json_file.name}")
        else:
            st.info("No saved searches yet")
    else:
        st.info("No data folder found")


with col2:

    if st.session_state.search_results:
        # Get combined data
        combined_data = st.session_state.search_results.get('data')

        if not combined_data:
            st.error("No data available in search results")
            st.stop()

        # Extract CVR and NVD data
        cvr_data = combined_data.get('cvr_response', {})
        nvd_data = combined_data.get('nvd_response', {})
        cve_id_display = st.session_state.search_results.get('cve_id', 'N/A')                 

        # ==================== AI SUMMARY FROM NVD ====================
        nvd_summary = extract_nvd_summary(nvd_data)

        if nvd_summary:
            ai_summary = generate_ai_summary(nvd_summary)

            st.markdown("""
                <div class="ai-summary-card">
                    <h3>🤖 AI-Generated CVE Summary</h3>
                </div>
            """, unsafe_allow_html=True)

            st.write(ai_summary)

            col_a, col_b = st.columns(2)
            with col_a:
                st.markdown(f"**CVSS Score:** `{nvd_summary.get('cvss_score', 'N/A')}`")
            with col_b:
                st.markdown(f"**Severity:** `{nvd_summary.get('severity', 'N/A')}`")

            st.markdown(f"🔗 [More details on NVD](https://nvd.nist.gov/vuln/detail/{cve_id_display})")
        else:
            st.warning("⚠️ NVD data not available for this CVE")

        st.divider()

        # ==================== CVR BUG DETAILS ====================
        st.markdown("### 🛡️ Cisco CVR Bug Information")

        # Extract CVR data with intelligent fallback
        cvr_actual_data = None

        if isinstance(cvr_data, dict):
            if 'data' in cvr_data:
                cvr_actual_data = cvr_data['data']
            elif 'current_state' in cvr_data:
                cvr_actual_data = cvr_data
            elif 'cve_id' in cvr_data:
                cvr_actual_data = cvr_data

        # Validate and display
        if cvr_actual_data is None:
            st.error("❌ Could not extract CVR data - unexpected structure")
            st.info("The CVR response format may have changed. Check the debug expander above.")

        elif not isinstance(cvr_actual_data, dict):
            st.error("❌ CVR data is not in dictionary format")
            st.write("Type:", type(cvr_actual_data))

        elif 'current_state' not in cvr_actual_data:
            st.warning("⚠️ No 'current_state' found in CVR response")
            st.info("This CVE may not have Cisco platform-specific information.")

            if 'cve_id' in cvr_actual_data:
                st.write(f"- CVE ID: {cvr_actual_data['cve_id']}")
            st.write(f"- Keys: {', '.join(cvr_actual_data.keys())}")

        else:
            # SUCCESS - we have valid data with current_state
            platform_data = extract_platform_data(cvr_actual_data)

            if not platform_data:
                st.info("ℹ️ No platform entries found in current_state")
            else:
                # Display filters with pagination controls
                st.markdown("#### 🔍 Filter by Platform and Version")

                filter_col1, filter_col2, filter_col3 = st.columns([2, 2, 1])

                # Get unique platforms
                all_platforms = sorted(set([
                    item['platform'] for item in platform_data 
                    if item['platform'] != 'N/A'
                ]))

                with filter_col1:
                    selected_platform = st.selectbox(
                        "Select Platform",
                        options=["All"] + all_platforms,
                        index=0,
                        key="platform_filter"
                    )

                with filter_col2:
                    # Filter versions based on selected platform
                    if selected_platform == "All":
                        all_versions = sorted(set([
                            item['version'] for item in platform_data 
                            if item['version'] != 'N/A'
                        ]))
                    else:
                        all_versions = sorted(set([
                            item['version'] for item in platform_data 
                            if item['platform'] == selected_platform and item['version'] != 'N/A'
                        ]))

                    selected_version = st.selectbox(
                        "Select Version",
                        options=["All"] + all_versions,
                        index=0,
                        key="version_filter"
                    )

                with filter_col3:
                    items_per_page = st.selectbox(
                        "Items/Page",
                        options=[5, 10, 20, 50, 100],
                        index=1,
                        key="items_per_page_selector"
                    )
                    st.session_state.items_per_page = items_per_page

                # Filter data
                filtered_data = [
                    item for item in platform_data
                    if (selected_platform == "All" or item['platform'] == selected_platform)
                    and (selected_version == "All" or item['version'] == selected_version)
                ]

                st.divider()

                # Display table with fixed versions and pagination
                if filtered_data:
                    # ===== GROUP DATA FIRST (BEFORE PAGINATION) =====
                    from collections import Counter, defaultdict
                    
                    # Group by (platform, bug_ids) to combine versions
                    def create_group_dict():
                        return {'versions': [], 'disposition': 'N/A', 'bug_ids': []}
                    
                    platform_bug_map = defaultdict(create_group_dict)
                    
                    # Group ALL filtered data first
                    for item in filtered_data:
                        # Create key from platform and bug_ids
                        bug_ids = item.get('bug_ids', [])
                        if not bug_ids:
                            bug_ids = []
                        bug_ids_key = tuple(sorted(bug_ids))
                        platform = item['platform']
                        key = (platform, bug_ids_key)
                        
                        # Add version to list
                        platform_bug_map[key]['versions'].append(item['version'])
                        
                        # Store bug_ids and disposition
                        if not platform_bug_map[key]['bug_ids']:
                            platform_bug_map[key]['bug_ids'] = bug_ids
                        if platform_bug_map[key]['disposition'] == 'N/A':
                            platform_bug_map[key]['disposition'] = item.get('disposition', 'N/A')
                    
                    # Convert grouped data to list for pagination
                    grouped_items = []
                    for (platform, bug_ids_key), group_data in platform_bug_map.items():
                        # Combine versions
                        versions_list = group_data.get('versions', [])
                        if not isinstance(versions_list, list):
                            versions_list = []
                        sorted_versions = sorted(set(versions_list))
                        
                        grouped_items.append({
                            'platform': platform,
                            'bug_ids': group_data.get('bug_ids', []),
                            'versions': sorted_versions,  # List of versions
                            'disposition': group_data.get('disposition', 'N/A')
                        })
                    
                    # Calculate pagination on GROUPED data
                    total_items = len(filtered_data)  # Original count
                    total_grouped_items = len(grouped_items)  # Grouped count
                    total_pages = (total_grouped_items - 1) // st.session_state.items_per_page + 1 if total_grouped_items > 0 else 1
                    
                    # Reset page if out of bounds
                    if st.session_state.current_page >= total_pages:
                        st.session_state.current_page = 0
                    
                    # Pagination header
                    st.markdown(f"#### 📊 Bug Information")
                
                    
                    # Pagination controls
                    pagination_col1, pagination_col2, pagination_col3, pagination_col4, pagination_col5 = st.columns([1, 1, 2, 1, 1])
                    
                    with pagination_col1:
                        if st.button("⏮️ First", disabled=st.session_state.current_page == 0, use_container_width=True):
                            st.session_state.current_page = 0
                            st.rerun()
                    
                    with pagination_col2:
                        if st.button("◀️ Prev", disabled=st.session_state.current_page == 0, use_container_width=True):
                            st.session_state.current_page -= 1
                            st.rerun()
                    
                    with pagination_col3:
                        st.markdown(f"<div style='text-align: center; padding-top: 8px;'><strong>Page {st.session_state.current_page + 1} of {total_pages}</strong></div>", unsafe_allow_html=True)
                    
                    with pagination_col4:
                        if st.button("Next ▶️", disabled=st.session_state.current_page >= total_pages - 1, use_container_width=True):
                            st.session_state.current_page += 1
                            st.rerun()
                    
                    with pagination_col5:
                        if st.button("Last ⏭️", disabled=st.session_state.current_page >= total_pages - 1, use_container_width=True):
                            st.session_state.current_page = total_pages - 1
                            st.rerun()

                    # Apply pagination to grouped items
                    start_idx = st.session_state.current_page * st.session_state.items_per_page
                    end_idx = min(start_idx + st.session_state.items_per_page, total_grouped_items)
                    current_page_grouped = grouped_items[start_idx:end_idx]

                    # Collect bug IDs from current page
                    all_bug_ids = []
                    for item in current_page_grouped:
                        all_bug_ids.extend(item['bug_ids'])

                    # Remove duplicates
                    all_bug_ids = list(set(all_bug_ids))

                    # Fetch fixed versions if Bug API is enabled (only for current page)
                    verified_info_map = {}
                    if bug_api_enabled and all_bug_ids:
                        with st.spinner(f"🔍 Fetching fixed versions for {len(all_bug_ids)} bug(s) from Cisco Bug API..."):
                            verified_info_map = fetch_verified_releases_detailed(all_bug_ids)

                    # Collect all unique fixed versions from all bugs for dropdown
                    all_unique_releases = set()
                    if verified_info_map:
                        for bug_id, info in verified_info_map.items():
                            releases = info.get('releases', [])
                            all_unique_releases.update(releases)
                    
                    # Sort releases for display
                    sorted_all_releases = sorted(list(all_unique_releases))

                    # Build table rows from already-grouped data
                    from collections import Counter
                    
                    table_data = []
                    for item in current_page_grouped:
                        bug_ids = item.get('bug_ids', [])
                        if not bug_ids:
                            bug_ids = []
                        
                        # Create clickable bug ID links
                        if bug_ids and bug_ids != ['N/A']:
                            # For the first bug, use its URL (LinkColumn limitation)
                            first_bug_id = bug_ids[0]
                            first_bug_url = f"https://cdetsng.cisco.com/summary/#/defect/{first_bug_id}"
                            bug_ids_str = ", ".join(bug_ids)
                        else:
                            first_bug_url = ""
                            bug_ids_str = "N/A"
                        
                        # Get bug status and fixed versions for all bugs
                        all_verified_releases = []
                        bug_status_list = []
                        bug_disposition_list = []
                        valid_bug_ids = []  # Track bugs that aren't duplicate/junked
                        valid_bug_ids_with_status = {}  # Track bug ID -> status mapping
                        
                        # Resolved/Fixed statuses (for disposition "Fixed")
                        resolved_statuses = ['resolved', 'fixed']
                        # Other closed statuses
                        other_closed_statuses = ['closed', 'terminate', 'withdrawn']
                        # All closed statuses combined
                        closed_statuses = resolved_statuses + other_closed_statuses
                        # Statuses to filter out (don't show in table)
                        excluded_statuses = ['duplicate', 'junked']
                        
                        for bug_id in bug_ids:
                            if bug_id in verified_info_map:
                                info = verified_info_map[bug_id]
                                status = info.get('status', 'N/A')
                                
                                # Skip duplicate or junked bugs (but only if not "Not Affected")
                                bug_disposition = info.get('disposition', 'N/A')
                                if status and status.lower() in excluded_statuses and bug_disposition != 'Not Affected':
                                    continue
                                
                                # Track valid bugs with their status
                                valid_bug_ids.append(bug_id)
                                valid_bug_ids_with_status[bug_id] = status
                                
                                if status:
                                    bug_status_list.append(status)
                                
                                if bug_disposition:
                                    bug_disposition_list.append(bug_disposition)
                                
                                releases = info.get('releases', [])
                                if releases and isinstance(releases, list):
                                    all_verified_releases.extend(releases)
                        
                        # Skip this entry if all bugs are duplicate/junked
                        if not valid_bug_ids:
                            continue
                        
                        # Get ALL unique fixed versions (sorted)
                        unique_releases = sorted(list(set(all_verified_releases))) if all_verified_releases else []
                        # Store all releases as comma-separated string (will be formatted with chips later)
                        fixed_versions_str = ", ".join(unique_releases) if unique_releases else ("N/A" if bug_api_enabled else "API Offline")
                        
                        # # Determine disposition based on bug dispositions from bug details
                        # if bug_disposition_list:
                        #     # If all bugs have "Not Affected" disposition, use that
                        #     if all(d == 'Not Affected' for d in bug_disposition_list):
                        #         computed_disposition = "Not Affected"
                        #     # Check if ALL bugs are resolved/fixed specifically
                        #     elif bug_status_list and all(status.lower() in resolved_statuses for status in bug_status_list):
                        #         computed_disposition = "Fixed"
                        #     # Check if ALL bugs are closed (any closed status)
                        #     elif bug_status_list and all(status.lower() in closed_statuses for status in bug_status_list):
                        #         computed_disposition = "Closed"
                        #     else:
                        #         # Use most common disposition or fallback to CVR disposition
                        #         disposition_counter = Counter(bug_disposition_list)
                        #         most_common_disposition = disposition_counter.most_common(1)[0][0] if bug_disposition_list else item.get('disposition', 'N/A')
                        #         computed_disposition = most_common_disposition
                        # else:
                        #     computed_disposition = item.get('disposition', 'N/A')
                        
                        # Determine bug status string for display
                        if bug_status_list:
                            if all(status.lower() in resolved_statuses for status in bug_status_list):
                                bug_status_str = "Resolved"
                            elif all(status.lower() in closed_statuses for status in bug_status_list):
                                bug_status_str = "Closed"
                            else:
                                status_counter = Counter(bug_status_list)
                                most_common_status = status_counter.most_common(1)[0][0]
                                bug_status_str = most_common_status
                        else:
                            bug_status_str = "N/A" if bug_api_enabled else "API Offline"
                        
                        # Versions are already grouped in the item - extract just version numbers
                        versions_list = item.get('versions', [])
                        if not isinstance(versions_list, list):
                            versions_list = [versions_list]
                        # Clean version strings to show only version numbers
                        clean_versions = [str(v).strip() for v in versions_list]
                        versions_str = ", ".join(clean_versions)
                        
                        # Update bug_ids_str to only show valid bugs (not duplicate/junked)
                        if valid_bug_ids:
                            bug_ids_str = ", ".join(valid_bug_ids)
                            first_bug_url = f"https://cdetsng.cisco.com/summary/#/defect/{valid_bug_ids[0]}"
                        
                        # Create one row for this platform with combined versions
                        table_data.append({
                            'Bug IDs': bug_ids_str,
                            'Platform': item['platform'],
                            'Version': versions_str,
                            'Status': bug_status_str,
                            'Fixed Version': fixed_versions_str,
                        })

                    # Create current_page_data for backward compatibility with detailed view
                    # Expand grouped items back to individual platform-version entries
                    current_page_data = []
                    for item in current_page_grouped:
                        versions_list = item.get('versions', [])
                        if not isinstance(versions_list, list):
                            versions_list = [versions_list]
                        
                        # Create an entry for each version
                        for version in versions_list:
                            current_page_data.append({
                                'platform': item['platform'],
                                'version': version,
                                'bug_ids': item.get('bug_ids', [])
                            })
                    
                    # Display the table using HTML with Cisco color palette
                    st.markdown("##### Bug Information Table")
                    
                    # Cisco Color Palette
                    # Primary Blue: #049FD9 (Cisco Blue)
                    # Dark Blue: #005073 (Cisco Dark Blue)
                    # Light Blue: #6CC7E8 (Cisco Light Blue)
                    # Green: #6CC04A (Success)
                    # Orange: #F58220 (Warning)
                    # Red: #ED1C24 (Critical)
                    # Light Gray: #F5F5F5
                    # Medium Gray: #DCDCDC
                    
                    # Create HTML table with Cisco styling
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
                            overflow: visible;
                            position: relative;
                        }
                        .versions-expanded {
                            position: relative;
                            z-index: 100;
                        }
                        .cisco-table a {
                            color: #049FD9;
                            text-decoration: none;
                            font-weight: 500;
                            transition: color 0.2s ease;
                            margin-right: 8px;
                            display: inline-block;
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
                        .version-chip {
                            background-color: #E8F6FC;
                            color: #005073;
                            padding: 2px 8px;
                            border-radius: 12px;
                            font-size: 11px;
                            display: inline-block;
                            margin: 2px;
                        }
                        .version-chip-more {
                            background-color: #049FD9;
                            color: white;
                            font-weight: 600;
                            cursor: pointer;
                            transition: all 0.2s ease;
                        }
                        .version-chip-more:hover {
                            background-color: #005073;
                            transform: scale(1.05);
                        }
                        details[open] summary.version-chip-more {
                            background-color: #005073;
                        }
                    </style>
                    <div style='overflow-x: auto;'>
                        <table class='cisco-table'>
                            <thead>
                                <tr>
                                    <th> Platform</th>
                                    <th> Affected Version</th>
                                    <th> Bug IDs</th>
                                    <th> Status</th>
                                    <th> Fixed Version</th>
                                </tr>
                            </thead>
                            <tbody>
                    """
                    
                    for idx, row in enumerate(table_data):
                        html_table += "<tr>"
                        
                        # Platform
                        html_table += f"<td><strong>{row['Platform']}</strong></td>"
                        
                        # Version with chips and clickable "show more" using HTML details element
                        versions = row['Version'].split(", ")
                        if len(versions) <= 5:
                            version_html = "".join([f"<span class='version-chip'>{v}</span>" for v in versions])
                        else:
                            # Show first 4 versions
                            first_4_html = "".join([f"<span class='version-chip'>{v}</span>" for v in versions[:4]])
                            all_versions_html = "".join([f"<span class='version-chip' style='margin: 2px;'>{v}</span>" for v in versions])
                            
                            remaining_count = len(versions) - 4
                            
                            # Use HTML5 details/summary for native expand/collapse (no JavaScript needed)
                            version_html = f"""{first_4_html}
                                <details style='display: inline-block; margin-left: 4px;'>
                                    <summary class='version-chip-more' style='list-style: none; cursor: pointer;'>
                                        +{remaining_count} more
                                    </summary>
                                    <div style='margin-top: 10px; padding: 10px; background-color: #f5f5f5; border-radius: 4px; border-left: 3px solid #049FD9; max-width: 600px;'>
                                        <strong>All {len(versions)} versions:</strong><br/>
                                        <div style='margin-top: 6px; line-height: 1.8;'>
                                            {all_versions_html}
                                        </div>
                                    </div>
                                </details>
                            """
                        html_table += f"<td style='position: relative; overflow: visible;'>{version_html}</td>"
                        
                        # Bug IDs column with clickable links
                        bug_ids_cell = row['Bug IDs']
                        if bug_ids_cell and bug_ids_cell != "N/A":
                            bug_ids_list = bug_ids_cell.split(", ")
                            bug_links_html = []
                            for bug_id in bug_ids_list:
                                bug_url = f"https://cdetsng.cisco.com/summary/#/defect/{bug_id}"
                                bug_links_html.append(f"<a href='{bug_url}' target='_blank'>{bug_id}</a>")
                            html_table += f"<td>{''.join(bug_links_html)}</td>"
                        else:
                            html_table += f"<td style='color: #999;'>{bug_ids_cell}</td>"
                        
                        
                        # Status badge
                        status = row['Status']
                        if status == "Fixed":
                            status_color = "background-color: #6CC04A; color: white;"
                        elif status == "Open":
                            status_color = "background-color: #F58220; color: white;"
                        elif status == "N/A":
                            status_color = "background-color: #DCDCDC; color: #666;"
                        else:
                            status_color = "background-color: #049FD9; color: white;"
                        html_table += f"<td><span class='status-badge' style='{status_color}'>{status}</span></td>"
                        
                        # Fixed Version with chips and expandable "show more" (same as affected versions)
                        fixed_versions = row['Fixed Version']
                        if fixed_versions and fixed_versions not in ["N/A", "API Offline"]:
                            fixed_vers_list = fixed_versions.split(", ")
                            if len(fixed_vers_list) <= 5:
                                # Show all if 5 or fewer
                                fixed_html = "".join([f"<span class='version-chip' style='background-color: #E8FCE8; color: #2D5C2D;'>{v}</span>" for v in fixed_vers_list])
                            else:
                                # Show first 4 + expandable details
                                first_4_html = "".join([f"<span class='version-chip' style='background-color: #E8FCE8; color: #2D5C2D;'>{v}</span>" for v in fixed_vers_list[:4]])
                                all_fixed_html = "".join([f"<span class='version-chip' style='margin: 2px; background-color: #E8FCE8; color: #2D5C2D;'>{v}</span>" for v in fixed_vers_list])
                                
                                remaining_count = len(fixed_vers_list) - 4
                                
                                # Use HTML5 details/summary for native expand/collapse
                                fixed_html = f"""{first_4_html}
                                    <details style='display: inline-block; margin-left: 4px;'>
                                        <summary class='version-chip-more' style='list-style: none; cursor: pointer; background-color: #6CC04A;'>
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
                        html_table += f"<td style='position: relative; overflow: visible;'>{fixed_html}</td>"
                        
                        html_table += "</tr>"
                    
                    html_table += """
                            </tbody>
                        </table>
                    </div>
                    """
                    st.markdown(html_table, unsafe_allow_html=True)
                    
                    # Show range info with ACTUAL grouped count
                    total_grouped_rows = len(table_data)
                    st.caption(f"Showing {total_grouped_rows} grouped entries (from {total_items} total platform-version combinations)")
                    
                    # Additional info about grouping
                    if total_grouped_rows < total_items:
                        st.info(f"ℹ️ **Note:** {total_items} individual platform-version entries have been grouped into {total_grouped_rows} rows by combining versions with the same platform and bug IDs.")

                    # Show dropdown of all unique fixed versions if available
                    if sorted_all_releases and bug_api_enabled:
                        st.divider()
                        st.markdown("##### 📦 All Fixed Versions Available")
                        st.info(f"**Total unique fixed versions found:** {len(sorted_all_releases)}")
                        
                        # Create an expander with all releases
                        with st.expander(f"🔽 View All {len(sorted_all_releases)} Fixed Versions", expanded=False):
                            # Display in columns for better readability
                            cols_per_row = 4
                            for i in range(0, len(sorted_all_releases), cols_per_row):
                                cols = st.columns(cols_per_row)
                                for j, col in enumerate(cols):
                                    if i + j < len(sorted_all_releases):
                                        col.code(sorted_all_releases[i + j])

                else:
                    st.warning("No data matches the selected filters.")

        st.divider()

        # ==================== RAW DATA TABS ====================
        # Download button
        st.download_button(
            label="⬇️ Download Combined JSON",
            data=json.dumps(combined_data, indent=2),
            file_name=f"{cve_id_display}_combined.json",# change 6
            mime="application/json",
            use_container_width=True
        )

    else:
        st.info("👈 Enter CVE ID and Product Name to search")

        # Show example
        st.markdown("### Example Search")
        st.code("""
CVE ID: CVE-2023-44487
Product Name: Cisco Catalyst SD-WAN
        """)


# Sidebar
with st.sidebar:
    st.markdown("### 📊 Statistics")

    data_folder = Path('data')
    if data_folder.exists():
        json_files = list(data_folder.glob('*.json'))
        st.metric("Total Searches", len(json_files))

        # Calculate total size
        total_size = sum(f.stat().st_size for f in json_files)
        st.metric("Total Data", f"{total_size / 1024:.2f} KB")
    else:
        st.metric("Total Searches", 0)

    st.divider()

    st.markdown("### ⚙️ Settings")

    # API Status indicator
    if bug_api_enabled:
        st.success("✅ Bug API Enabled")
    else:
        st.error("❌ Bug API Disabled")

    auto_refresh = st.checkbox("Auto-refresh results", value=False)
    show_raw_json = st.checkbox("Show raw JSON by default", value=False)

    st.divider()

    st.markdown("### ℹ️ About")
    st.info("""
    **CVE Agent v2.3**

    Search and analyze Common Vulnerabilities and Exposures (CVE) data from:
    - Cisco PSIRT (CVR data)
    - NVD Database
    - Cisco Bug API (fixed versions)

    **Performance Features:**
    - ⚡ Pagination (5/10/20/50/100 items/page)
    - 🚀 Lazy loading for bug details
    - 💾 Aggressive caching (3600s TTL)
    - 📊 Optimized API calls (page-based)
    - 🔄 Session state management

    **Core Features:**
    - ✨ Fixed version information
    - 🐛 Detailed bug information
    - 📊 Enhanced filtering
    - 🔒 PSIRT CVE associations
    - 📅 Bug lifecycle dates

    All searches are saved locally in the `data/` folder.
    """)

    # Clear cache button
    if st.button("🗑️ Clear All Searches", use_container_width=True):
        if data_folder.exists():
            for file in data_folder.glob('*.json'):
                file.unlink()
            st.success("All searches cleared!")
            st.rerun()

    # Clear cache button
    if st.button("🔄 Clear Cache", use_container_width=True):
        st.cache_data.clear()
        st.cache_resource.clear()
        st.success("Cache cleared!")
        st.rerun()
