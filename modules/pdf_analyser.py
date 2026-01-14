"""
PDF Document Analyser with LLM Integration (Simplified - Direct Context)
Extracts text from PDFs and provides AI-powered analysis with full document context
No RAG/embeddings required - sends full document directly to LLM
"""

import os
import logging
from typing import List, Dict, Tuple, Optional
from datetime import datetime
import re
import base64
import requests

from langchain_openai import AzureChatOpenAI, ChatOpenAI
from langchain_core.messages import HumanMessage, SystemMessage
from dotenv import load_dotenv


load_dotenv()

# PDF Processing
try:
    from PyPDF2 import PdfReader
except ImportError:
    PdfReader = None

import tiktoken

# Setup logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class PDFAnalyser:
    """PDF Document Analyser with LLM capabilities (Direct Context - No RAG)"""
    
    def __init__(self, openai_api_key: Optional[str] = None):
        """
        Initialize the PDF Analyser (Simplified - No Embeddings/Vector Store)
        
        Args:
            openai_api_key: OpenAI API key. If None, will try to get from environment
        """
        self.api_key = openai_api_key or os.getenv("OPENAI_API_KEY")
        
        # Check if Azure OpenAI credentials are available
        self.use_azure = all([
            os.getenv("AZURE_TOKEN_URL"),
            os.getenv("AZURE_CLIENT_ID"),
            os.getenv("AZURE_CLIENT_SECRET"),
            os.getenv("OPEN_AI_MODEL"),
            os.getenv("AZURE_ENDPOINT"),
            os.getenv("OPEN_AI_API_VERSION"),
            os.getenv("APP_KEY")
        ])
        
        if not self.use_azure and not self.api_key:
            logger.warning("Neither Azure OpenAI nor OpenAI API key found. LLM features will be disabled.")
            self.llm_available = False
        else:
            self.llm_available = True
        
        # Store document text and chat history directly
        self.document_text = ""
        self.metadata = {}
        self.chat_history = []
        self.llm = None
        
        logger.info(f"PDFAnalyser initialized (Azure: {self.use_azure}, LLM Available: {self.llm_available})")

    def generate_openai_token(self):
        """Generate OAuth token for Azure OpenAI authentication"""
        token_url = os.getenv("AZURE_TOKEN_URL")
        client_id = os.getenv("AZURE_CLIENT_ID")
        client_secret = os.getenv("AZURE_CLIENT_SECRET")

        payload = "grant_type=client_credentials"

        value = base64.b64encode(f'{client_id}:{client_secret}'.encode('utf-8')).decode('utf-8')
        headers = {
            "Accept": "*/*",
            "Content-Type": "application/x-www-form-urlencoded",
            "Authorization": f"Basic {value}"
        }

        token_response = requests.request("POST", token_url, headers=headers, data=payload)
        
        return token_response
    
    def initialize_llm(self):
        """
        Initialize LLM (Azure OpenAI or standard OpenAI)
        
        Returns:
            LLM instance
        """
        if self.llm:
            return self.llm
            
        if self.use_azure:
            self.llm = AzureChatOpenAI(
                model=os.getenv("OPEN_AI_MODEL"), 
                azure_endpoint=os.getenv("AZURE_ENDPOINT"), 
                api_key=self.generate_openai_token().json()["access_token"],  
                api_version=os.getenv("OPEN_AI_API_VERSION"),
                model_kwargs={"user": f'{{"appkey": "{os.getenv("APP_KEY")}"}}'},
                default_headers={"user": f'{{"appkey": "{os.getenv("APP_KEY")}"}}'}
            )
            logger.info(f"Initialized Azure OpenAI LLM: {os.getenv('OPEN_AI_MODEL')}")
        else:
            self.llm = ChatOpenAI(
                model="gpt-3.5-turbo",
                temperature=0.3,
                api_key=self.api_key
            )
            logger.info("Initialized OpenAI LLM: gpt-3.5-turbo")
        
        return self.llm
        
    def extract_text_from_pdf(self, pdf_file) -> Tuple[str, Dict]:
        """
        Extract text from PDF file
        
        Args:
            pdf_file: Uploaded PDF file (Streamlit UploadedFile object)
            
        Returns:
            Tuple of (extracted_text, metadata)
        """
        if PdfReader is None:
            raise ImportError("PyPDF2 is not installed. Please install it to extract PDF text.")
        
        try:
            pdf_reader = PdfReader(pdf_file)
            
            # Extract metadata
            metadata = {
                'num_pages': len(pdf_reader.pages),
                'filename': pdf_file.name,
                'filesize': pdf_file.size,
                'extraction_time': datetime.now().isoformat()
            }
            
            # Try to extract PDF metadata
            if pdf_reader.metadata:
                metadata.update({
                    'title': pdf_reader.metadata.get('/Title', 'Unknown'),
                    'author': pdf_reader.metadata.get('/Author', 'Unknown'),
                    'subject': pdf_reader.metadata.get('/Subject', 'Unknown'),
                    'creator': pdf_reader.metadata.get('/Creator', 'Unknown'),
                    'producer': pdf_reader.metadata.get('/Producer', 'Unknown'),
                    'creation_date': pdf_reader.metadata.get('/CreationDate', 'Unknown'),
                })
            
            # Extract text from all pages
            text = ""
            for page_num, page in enumerate(pdf_reader.pages):
                try:
                    page_text = page.extract_text()
                    text += f"\n--- Page {page_num + 1} ---\n{page_text}"
                except Exception as e:
                    logger.error(f"Error extracting text from page {page_num + 1}: {e}")
                    continue
            
            self.document_text = text
            self.metadata = metadata
            
            logger.info(f"Extracted {len(text)} characters from {metadata['num_pages']} pages")
            
            return text, metadata
            
        except Exception as e:
            logger.error(f"Error reading PDF: {e}")
            raise
    
    def count_tokens(self, text: str, model: str = "gpt-3.5-turbo") -> int:
        """
        Count the number of tokens in text
        
        Args:
            text: Text to count tokens for
            model: Model name for tokenizer
            
        Returns:
            Number of tokens
        """
        try:
            encoding = tiktoken.encoding_for_model(model)
            return len(encoding.encode(text))
        except Exception as e:
            logger.error(f"Error counting tokens: {e}")
            # Rough estimate: ~4 characters per token
            return len(text) // 4
    
    def truncate_text_for_context(self, text: str, max_tokens: int = 120000) -> str:
        """
        Truncate text to fit within token limit
        
        Args:
            text: Text to truncate
            max_tokens: Maximum tokens allowed
            
        Returns:
            Truncated text
        """
        token_count = self.count_tokens(text)
        if token_count <= max_tokens:
            return text
        
        # Rough estimate: truncate by character ratio
        ratio = max_tokens / token_count
        truncated_length = int(len(text) * ratio * 0.95)  # 95% to be safe
        truncated = text[:truncated_length]
        
        logger.warning(f"Document truncated from {token_count} to ~{max_tokens} tokens")
        return truncated + "\n\n[... Document truncated due to length ...]"
    
    def generate_summary(self, max_length: str = "comprehensive") -> Dict[str, any]:
        """
        Generate AI summary of the document
        
        Args:
            max_length: "brief", "standard", or "comprehensive"
            
        Returns:
            Dictionary with summary and metadata
        """
        if not self.llm_available:
            return {
                'summary': "LLM features not available. Please install required packages and configure API key.",
                'error': True
            }
        
        if not self.document_text:
            return {
                'summary': "No document loaded. Please upload a PDF first.",
                'error': True
            }
        
        try:
            # Initialize LLM if not already done
            llm = self.initialize_llm()
            
            # Truncate document if needed (keep within context window)
            truncated_doc = self.truncate_text_for_context(self.document_text, max_tokens=100000)
            
            # Create summary prompt based on length preference
            if max_length == "brief":
                detail_instruction = "Provide a brief 3-5 sentence executive summary."
            elif max_length == "comprehensive":
                detail_instruction = "Provide a detailed, comprehensive analysis with all important details."
            else:  # standard
                detail_instruction = "Provide a balanced summary covering key points."
            
            system_prompt = """You are a cybersecurity expert analyzing security assessment and penetration testing documents. 
Your role is to extract, summarize, and highlight critical security information."""

            user_prompt = f"""Analyze this security assessment/penetration testing document and provide a comprehensive summary.

Document Content:
{truncated_doc}

{detail_instruction}

Please structure your response with the following sections:

1. **Executive Summary**: High-level overview (2-3 sentences)
2. **Key Findings**: List the most critical security findings, vulnerabilities, or risks
3. **Severity Breakdown**: Number of critical, high, medium, and low severity issues (if mentioned)
4. **Affected Systems**: List of systems, applications, or components tested
5. **Top Recommendations**: 3-5 most important remediation actions
6. **Overall Risk Assessment**: Overall security posture

Format the response in clear markdown sections."""
            
            messages = [
                SystemMessage(content=system_prompt),
                HumanMessage(content=user_prompt)
            ]
            
            response = llm.invoke(messages)
            summary_text = response.content
            
            # Try to extract severity counts using regex
            severity_pattern = r'(Critical|High|Medium|Low):\s*(\d+)'
            severity_matches = re.findall(severity_pattern, summary_text, re.IGNORECASE)
            severity_counts = {match[0].lower(): int(match[1]) for match in severity_matches}
            
            return {
                'summary': summary_text,
                'severity_counts': severity_counts,
                'token_count': self.count_tokens(summary_text),
                'generated_at': datetime.now().isoformat(),
                'error': False
            }
            
        except Exception as e:
            logger.error(f"Error generating summary: {e}")
            return {
                'summary': f"Error generating summary: {str(e)}",
                'error': True
            }
    
    def extract_key_insights(self) -> Dict[str, any]:
        """
        Extract key insights from the document
        
        Returns:
            Dictionary with categorized insights
        """
        if not self.llm_available:
            return {'error': 'LLM features not available'}
        
        if not self.document_text:
            return {'error': 'No document loaded'}
        
        try:
            llm = self.initialize_llm()
            
            # Truncate document if needed
            truncated_doc = self.truncate_text_for_context(self.document_text, max_tokens=100000)
            
            system_prompt = """You are a cybersecurity expert analyzing security assessment documents. 
Extract and categorize key security insights."""

            user_prompt = f"""Extract key insights from this security assessment document.

Document Content:
{truncated_doc}

Please extract and categorize the following (use bullet points):

1. **Critical Vulnerabilities**: List each critical vulnerability found
2. **High-Risk Areas**: Systems or components with highest risk
3. **Attack Vectors**: Potential attack methods identified
4. **Compliance Issues**: Any regulatory or compliance gaps
5. **Quick Wins**: Easy-to-fix issues that would improve security

Format each section with clear bullet points."""
            
            messages = [
                SystemMessage(content=system_prompt),
                HumanMessage(content=user_prompt)
            ]
            
            response = llm.invoke(messages)
            insights_text = response.content
            
            return {
                'insights': insights_text,
                'generated_at': datetime.now().isoformat(),
                'error': False
            }
            
        except Exception as e:
            logger.error(f"Error extracting insights: {e}")
            return {'error': str(e)}
    
    def chat(self, question: str) -> Dict[str, any]:
        """
        Chat with the document - sends question with full document context
        
        Args:
            question: User's question
            
        Returns:
            Dictionary with answer
        """
        if not self.llm_available:
            return {
                'answer': "LLM features not available. Please configure API key.",
                'error': True
            }
        
        if not self.document_text:
            return {
                'answer': "No document loaded. Please upload a PDF first.",
                'error': True
            }
        
        try:
            llm = self.initialize_llm()
            
            # Truncate document if needed
            truncated_doc = self.truncate_text_for_context(self.document_text, max_tokens=100000)
            
            # Build conversation context with chat history
            conversation_context = ""
            if self.chat_history:
                conversation_context = "\n\nPrevious conversation:\n"
                for entry in self.chat_history[-5:]:  # Last 5 exchanges
                    conversation_context += f"Q: {entry['question']}\nA: {entry['answer']}\n\n"
            
            system_prompt = """You are a cybersecurity expert analyzing a security assessment document. 
Answer questions based on the document content. Be specific and cite relevant sections when possible.
If information is not in the document, clearly state that."""

            user_prompt = f"""Document Content:
{truncated_doc}
{conversation_context}

Current Question: {question}

Provide a detailed, technical answer based on the document. Include relevant details such as:
- Specific findings or vulnerabilities
- Severity levels and CVSS scores (if mentioned)
- Affected systems or components
- Remediation recommendations
- Any other relevant technical details

Answer:"""
            
            messages = [
                SystemMessage(content=system_prompt),
                HumanMessage(content=user_prompt)
            ]
            
            response = llm.invoke(messages)
            answer = response.content
            
            # Store in chat history
            self.chat_history.append({
                'question': question,
                'answer': answer,
                'timestamp': datetime.now().isoformat()
            })
            
            return {
                'answer': answer,
                'error': False
            }
            
        except Exception as e:
            logger.error(f"Error in chat: {e}")
            return {
                'answer': f"Error: {str(e)}",
                'error': True
            }
    
    def get_chat_history(self) -> List[Dict]:
        """Get chat history"""
        return self.chat_history
    
    def get_document_stats(self) -> Dict[str, any]:
        """
        Get statistics about the loaded document
        
        Returns:
            Dictionary with document statistics
        """
        if not self.document_text:
            return {'error': 'No document loaded'}
        
        stats = {
            'total_characters': len(self.document_text),
            'total_tokens': self.count_tokens(self.document_text),
            'num_pages': self.metadata.get('num_pages', 0),
            'filename': self.metadata.get('filename', 'Unknown'),
            'filesize': self.metadata.get('filesize', 0),
        }
        
        # Extract security findings
        findings = extract_security_findings(self.document_text)
        stats.update(findings)
        
        return stats
    
    def reset(self):
        """Reset the analyser state"""
        self.chat_history = []
        self.document_text = ""
        self.metadata = {}
        self.llm = None
        logger.info("Analyser reset")


def extract_security_findings(text: str) -> Dict[str, any]:
    """
    Extract security findings from text using regex patterns
    
    Args:
        text: Document text
        
    Returns:
        Dictionary with findings
    """
    # Search for CVE references
    cve_pattern = r'CVE-\d{4}-\d{4,}'
    cves = re.findall(cve_pattern, text, re.IGNORECASE)
    
    # Search for CVSS scores
    cvss_pattern = r'CVSS[\s:]*(\d+\.?\d*)'
    cvss_scores = re.findall(cvss_pattern, text, re.IGNORECASE)
    
    # Count severity mentions
    critical_count = len(re.findall(r'\bcritical\b', text, re.IGNORECASE))
    high_count = len(re.findall(r'\bhigh\b.*\b(risk|severity|vulnerability)', text, re.IGNORECASE))
    medium_count = len(re.findall(r'\bmedium\b.*\b(risk|severity|vulnerability)', text, re.IGNORECASE))
    low_count = len(re.findall(r'\blow\b.*\b(risk|severity|vulnerability)', text, re.IGNORECASE))
    
    return {
        'cves_found': list(set(cves)),
        'cve_count': len(set(cves)),
        'cvss_scores': cvss_scores,
        'severity_mentions': {
            'critical': critical_count,
            'high': high_count,
            'medium': medium_count,
            'low': low_count
        }
    }