import requests
import os 
import base64
from dotenv import load_dotenv

load_dotenv()

from langchain_openai import AzureChatOpenAI
from langchain_core.prompts import ChatPromptTemplate

def generate_openai_token():
    token_url = os.getenv("AZURE_TOKEN_URL", "")
    client_id = os.getenv("AZURE_CLIENT_ID", "")
    client_secret = os.getenv("AZURE_CLIENT_SECRET", "")

    payload = "grant_type=client_credentials"

    value = base64.b64encode(f'{client_id}:{client_secret}'.encode('utf-8')).decode('utf-8')
    headers = {
        "Accept": "*/*",
        "Content-Type": "application/x-www-form-urlencoded",
        "Authorization": f"Basic {value}"
    }

    token_response = requests.request("POST", token_url, headers=headers, data=payload)

    
    return token_response


def initialize_llm():

  llm = AzureChatOpenAI(model= os.getenv("OPEN_AI_MODEL", "gpt-4.1"), 
                        azure_endpoint = os.getenv("AZURE_ENDPOINT", "https://chat-ai.cisco.com"), 
                        api_key=generate_openai_token().json()["access_token"],  
                        api_version= os.getenv("OPEN_AI_API_VERSION"),
                        model_kwargs={"user": f'{{"appkey": "{os.getenv("APP_KEY")}"}}'},
                        default_headers={"user": f'{{"appkey": "{os.getenv("APP_KEY")}"}}'}
        ) 
  return llm


def call_llm_api(prompt_text, llm):
    prompt = ChatPromptTemplate.from_messages([
        ("human", "{text_content}"),
    ])

    chain = prompt | llm

    try:
        response = chain.invoke({"text_content": prompt_text})
        generated_text = response.content
        return generated_text
    except Exception as e:
        print(f"Error during LLM API call via Langchain: {e}")
        return f"Error: LLM API call failed - {e}"
  

def fetch_nvd_cve_data(cve_id):
    """Fetch CVE details from the NVD API"""
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
    
    try:
        response = requests.get(url, timeout=15)
        response.raise_for_status()
        data = response.json()
        
        # CHECK: Ensure we got valid JSON
        if not data or not isinstance(data, dict):
            print(f"Invalid NVD response for {cve_id}")
            return None
            
        return data
        
    except requests.Timeout:
        print(f"NVD API timeout for {cve_id}")
        return None
    except requests.RequestException as e:
        print(f"Error fetching NVD data: {e}")
        return None
    except Exception as e:
        print(f"Unexpected error: {e}")
        return None


def extract_nvd_summary(nvd_data):
    """Extract description, CVSS score, severity from NVD data"""
    
    # CHECK: Handle None or invalid input
    if not nvd_data or not isinstance(nvd_data, dict):
        return None
    
    # Check for vulnerabilities key in NVD API v2
    if 'vulnerabilities' not in nvd_data:
        return None
    
    vulnerabilities = nvd_data.get('vulnerabilities', [])
    if not vulnerabilities or len(vulnerabilities) == 0:
        return None
    
    cve = vulnerabilities[0].get('cve', {})
    if not cve:
        return None

    # Description
    descriptions = cve.get('descriptions', [])
    description = ""
    if descriptions:
        description = descriptions[0].get('value', '')

    # CVSS v3 score and severity
    metrics = cve.get('metrics', {})
    cvss_score = "N/A"
    severity = "N/A"

    cvss_metric_v31 = metrics.get('cvssMetricV31', [])
    if cvss_metric_v31:
        cvss_score = cvss_metric_v31[0].get('cvssData', {}).get('baseScore', 'N/A')
        severity = cvss_metric_v31[0].get('cvssData', {}).get('baseSeverity', 'N/A')
    else:
        cvss_metric_v2 = metrics.get('cvssMetricV2', [])
        if cvss_metric_v2:
            cvss_score = cvss_metric_v2[0].get('cvssData', {}).get('baseScore', 'N/A')
            severity = cvss_metric_v2[0].get('baseSeverity', 'N/A')

    # Affected software (CPE URIs)
    configurations = cve.get('configurations', [])
    affected_softwares = set()
    
    for config in configurations:
        nodes = config.get('nodes', [])
        for node in nodes:
            cpe_matches = node.get('cpeMatch', [])
            for cpe_match in cpe_matches:
                criteria = cpe_match.get('criteria')
                if criteria:
                    affected_softwares.add(criteria)

    return {
        'description': description,
        'cvss_score': cvss_score,
        'severity': severity,
        'affected_softwares': list(affected_softwares)
    }


def generate_ai_summary(nvd_summary):
    """Generate AI summary using LLM from extracted NVD data"""
    
    # CHECK: Handle None input
    if not nvd_summary or not isinstance(nvd_summary, dict):
        return "NVD summary not available."
    
    description = nvd_summary.get('description', 'No description available')

    prompt = (f"Summarize the following CVE information into a concise paragraph:\n\n"
              f"Description: {description}\n"
              f"Focus on key impact and risk.")

    try:
        client = initialize_llm()
        response = call_llm_api(prompt, client)
        return response
    except Exception as e:
        print(f"LLM call error: {e}")
        # Fallback to simple summary
        return f"{description}"


