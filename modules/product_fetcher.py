"""
Product Fetcher Module
Fetches product names from Cisco PSIRT API
"""

import os
import requests
from typing import List, Optional
from requests_oauthlib import OAuth2Session
from oauthlib.oauth2 import BackendApplicationClient
from dotenv import load_dotenv
import logging
import time

load_dotenv()

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s %(levelname)s %(message)s'
)


class ProductFetcher:
    """Fetch product names from Cisco PSIRT API"""
    
    def __init__(self):
        """Initialize with credentials from environment variables"""
        self.token_url = os.getenv(
            "CVR_TOKEN_URL",
            "https://sso-345c0691.sso.duosecurity.com/oauth/DIJGTZ6REZAJGAW4NEHZ/token"
        )
        self.client_id = os.getenv("CVR_CLIENT_ID", "")
        self.client_secret = os.getenv("CVR_CLIENT_SECRET", "")
        self.api_base_url = os.getenv(
            "CVR_API_BASE_URL",
            "https://psirt.cisco.com/cvedb/connectors/api/v2"
        )
        self.access_token = None
        self.session = None
    
    def _get_oauth_session(self) -> OAuth2Session:
        """Get OAuth2 session with access token"""
        try:
            time.sleep(0.1)
            client = BackendApplicationClient(client_id=self.client_id)
            oauth = OAuth2Session(client=client)
            
            self.access_token = oauth.fetch_token(
                self.token_url,
                client_id=self.client_id,
                client_secret=self.client_secret
            )
            
            self.session = OAuth2Session(
                client_id=self.client_id,
                token=self.access_token
            )
            
            return self.session
        except Exception as e:
            logging.error(f"Error getting OAuth session: {e}")
            raise
    
    def get_all_products(self) -> List[str]:
        """
        Fetch all product names from Cisco PSIRT API
        
        Returns:
            List of product names
        """
        try:
            session = self._get_oauth_session()
            
            # Endpoint to get products list
            # Remove /dispositions from base URL if present to avoid duplication
            base_url = self.api_base_url.rstrip('/').replace('/dispositions', '')
            url = f"{base_url}/dispositions/products"
            
            headers = {
                "accept": "application/json"
            }
            
            logging.info(f"Fetching products from: {url}")
            response = session.get(url, headers=headers)
            response.raise_for_status()
            
            # Check if response has content
            if not response.content or len(response.content.strip()) == 0:
                logging.warning(f"Empty response from {url}")
                return self._get_fallback_products()
            
            # Check content type
            content_type = response.headers.get('content-type', '')
            if 'application/json' not in content_type.lower():
                logging.warning(f"Invalid content type: {content_type}. Using fallback products.")
                return self._get_fallback_products()
            
            # Try to parse JSON
            try:
                data = response.json()
            except json.JSONDecodeError as json_err:
                logging.error(f"Failed to parse JSON response: {json_err}. Using fallback products.")
                return self._get_fallback_products()
            
            # Extract product names from response
            # The actual structure depends on the API response format
            products = []
            
            if isinstance(data, dict):
                # If response has a 'products' key
                if 'products' in data:
                    products = data['products']
                # If response has 'data' key with products
                elif 'data' in data:
                    products = data['data']
                # If response is a list of product objects
                elif 'results' in data:
                    products = [p.get('name', p.get('product_name', '')) for p in data['results']]
            elif isinstance(data, list):
                # If response is directly a list of products
                products = data
            
            # Handle if products are objects with 'name' field
            if products and isinstance(products[0], dict):
                products = [
                    p.get('name', p.get('product_name', p.get('software_name', '')))
                    for p in products
                ]
            
            # Filter out empty strings and sort
            products = sorted([p for p in products if p])
            
            logging.info(f"Fetched {len(products)} products")
            return products
            
        except requests.exceptions.HTTPError as e:
            if e.response.status_code == 404:
                logging.warning("Products endpoint not found (404)")
                return self._get_fallback_products()
            else:
                logging.error(f"HTTP error fetching products: {e}")
                return self._get_fallback_products()
        except Exception as e:
            logging.error(f"Error fetching products: {e}")
            return self._get_fallback_products()
    
    def search_products(self, query: str) -> List[str]:
        """
        Search for products matching a query
        
        Args:
            query: Search term
            
        Returns:
            List of matching product names
        """
        try:
            session = self._get_oauth_session()
            
            url = f"{self.api_base_url}/dispositions/products/search"
            
            headers = {
                "accept": "application/json"
            }
            
            params = {
                "q": query
            }
            
            logging.info(f"Searching products with query: {query}")
            response = session.get(url, headers=headers, params=params)
            response.raise_for_status()
            
            data = response.json()
            
            # Extract product names from response
            products = []
            if isinstance(data, dict) and 'products' in data:
                products = data['products']
            elif isinstance(data, list):
                products = data
            
            # Handle if products are objects
            if products and isinstance(products[0], dict):
                products = [p.get('name', p.get('product_name', '')) for p in products]
            
            return sorted([p for p in products if p])
            
        except Exception as e:
            logging.error(f"Error searching products: {e}")
            return []
    
    def _get_fallback_products(self) -> List[str]:
        """
        Return a fallback list of common Cisco products
        
        Returns:
            List of common Cisco product names
        """
        return [
            "Cisco IOS XE Software",
            "Cisco IOS XR Software",
            "Cisco NX-OS Software",
            "Cisco Catalyst SD-WAN",
            "Cisco Application Policy Infrastructure Controller (APIC)",
            "Cisco Adaptive Security Appliance (ASA) Software",
            "Cisco FirePOWER Services Software for ASA",
            "Cisco Firepower Management Center",
            "Cisco Firepower Threat Defense (FTD)",
            "Cisco Identity Services Engine (ISE)",
            "Cisco Secure Email Gateway",
            "Cisco Secure Web Appliance",
            "Cisco Umbrella",
            "Cisco Webex",
            "Cisco AnyConnect Secure Mobility Client",
            "Cisco Unified Communications Manager",
            "Cisco Unity Connection",
            "Cisco TelePresence Video Communication Server (VCS)",
            "Cisco Prime Infrastructure",
            "Cisco DNA Center",
            "Cisco SD-WAN vManage",
            "Cisco SD-WAN vBond",
            "Cisco SD-WAN vSmart",
            "Cisco SD-WAN vEdge",
            "Cisco Meraki MR",
            "Cisco Meraki MS",
            "Cisco Meraki MX",
            "Cisco HyperFlex",
            "Cisco UCS Manager",
            "Cisco Intersight"
        ]


def test_product_fetcher():
    """Test function to demonstrate product fetching"""
    print("\n" + "="*50)
    print("Product Fetcher Test")
    print("="*50 + "\n")
    
    try:
        fetcher = ProductFetcher()
        
        print("Fetching all products...")
        products = fetcher.get_all_products()
        
        print(f"\nFound {len(products)} products:")
        for i, product in enumerate(products[:10], 1):
            print(f"  {i}. {product}")
        
        if len(products) > 10:
            print(f"  ... and {len(products) - 10} more")
        
    except Exception as e:
        print(f"Error: {e}")


# Singleton instance for caching
_product_fetcher_instance = None

def get_product_fetcher() -> ProductFetcher:
    """Get or create ProductFetcher singleton instance"""
    global _product_fetcher_instance
    if _product_fetcher_instance is None:
        _product_fetcher_instance = ProductFetcher()
    return _product_fetcher_instance


if __name__ == "__main__":
    test_product_fetcher()
