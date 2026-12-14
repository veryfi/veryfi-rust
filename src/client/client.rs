use hmac_sha256::HMAC;
#[cfg(test)]
use mockito::server_url;
use reqwest::blocking::Client as Session;
use reqwest::Method;
use serde_json::{Map, Value};
use std::fs::File;
use std::io::prelude::*;
use std::io::BufReader;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use utf8_decode::Decoder;

/// Prefix of client-scoped API keys, which authenticate as `Authorization: Bearer <key>`.
const BEARER_KEY_PREFIX: &str = "vrfk_";

/// The only API version that accepts client-scoped (`vrfk_`) keys.
const BEARER_API_VERSION: &str = "v8";

/// Error raised when a client-scoped key is used with an API version other than v8.
const BEARER_API_VERSION_ERROR: &str = "Client-scoped (vrfk_) API keys only work with API v8";

/// Veryfi Rust Client to call Veryfi API.
pub struct Client {
    /// Client id provided by Veryfi.
    pub client_id: String,
    /// Client secret provided by Veryfi.
    pub client_secret: String,
    /// Username provided by Veryfi. Not needed for client-scoped (`vrfk_`) keys; leave it empty.
    pub username: String,
    /// Api key provided by Veryfi. A client-scoped key (starting with `vrfk_`) is sent as
    /// `Authorization: Bearer <key>`; any other key is sent as `Authorization: apikey <username>:<key>`.
    pub api_key: String,
    /// Base URL to Veryfi API.
    pub url: String,
    /// Api Version. Client-scoped (`vrfk_`) keys only work with `v8`.
    pub api_version: String,
    /// Api timeout to call Veryfi API by default 120.
    pub api_timeout: Duration,
}

impl Client {
    /// Build the `Authorization` header value for the configured api key.
    ///
    /// Client-scoped keys (starting with `vrfk_`) use `Bearer <key>` and need no username;
    /// any other key uses the legacy `apikey <username>:<key>` format.
    fn authorization_header(&self) -> String {
        if self.api_key.starts_with(BEARER_KEY_PREFIX) {
            format!("Bearer {}", self.api_key)
        } else {
            format!("apikey {}:{}", self.username, self.api_key)
        }
    }

    /// Check that the api key can be used with the configured api version.
    ///
    /// * `return` - An error message if a client-scoped (`vrfk_`) key is used with a version other than v8.
    fn check_api_version(&self) -> Result<(), &'static str> {
        if self.api_key.starts_with(BEARER_KEY_PREFIX) && self.api_version != BEARER_API_VERSION {
            Err(BEARER_API_VERSION_ERROR)
        } else {
            Ok(())
        }
    }

    fn get_url(&self) -> String {
        #[cfg(not(test))]
        return format!("{}{}/partner", self.url, self.api_version);
        #[cfg(test)]
        return server_url();
    }

    /// Generate unique signature for payload params.
    /// # Arguments
    ///
    /// * `payload_params` - Map object with payload params to send to Veryfi.
    /// * `timestamp` - timestamp to generate signature.
    ///
    /// * `return` - A String with unique signature generated using the client_secret and the payload.
    fn generate_signature(&self, payload_params: &Map<String, Value>, timestamp: u128) -> String {
        let mut payload: String = format!("timestamp:{}", timestamp);
        for (key, value) in payload_params.clone() {
            payload = format!("{},{}:{}", payload, key, value);
        }
        let const_payload: String = payload;
        let payload_bytes = const_payload.as_bytes();
        let temporary_signature = HMAC::mac(payload_bytes, self.client_secret.as_bytes());
        let without_encode_signature = base64::encode(temporary_signature);
        let base64_signature = without_encode_signature.as_bytes();
        let decoder = Decoder::new(base64_signature.iter().cloned());
        let mut signature = String::new();
        for character in decoder {
            signature.push(character.unwrap());
        }
        return signature;
    }

    /// Submit the HTTP request.
    /// # Arguments
    ///
    /// * `http_verb` - The Http method.
    /// * `endpoint_name` - Endpoint name such as "documents", "users", etc.
    /// * `request_arguments` - Map object with payload params to send to Veryfi.
    ///
    /// * `return` - A String with the JSON response data.
    ///
    /// # Panics
    ///
    /// Panics without sending anything if a client-scoped (`vrfk_`) key is used with an
    /// api version other than v8.
    fn request(
        &self,
        http_verb: reqwest::Method,
        endpoint_name: String,
        request_arguments: &Map<String, Value>,
    ) -> String {
        if let Err(message) = self.check_api_version() {
            panic!("{}", message);
        }
        let time_stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let signature = self.generate_signature(request_arguments, time_stamp);
        let api_url = format!("{}{}", self.get_url(), endpoint_name);
        let request = Session::new()
            .request(http_verb, api_url)
            .header("User-Agent", "Rust Veryfi-Rust/1.2.0")
            .header("Accept", "application/json")
            .header("Content-Type", "application/json")
            .header("Client-Id", self.client_id.clone())
            .header("Authorization", self.authorization_header())
            .header("X-Veryfi-Request-Timestamp", time_stamp.to_string())
            .header("X-Veryfi-Request-Signature", signature)
            .json(request_arguments)
            .timeout(self.api_timeout);
        return request.send().unwrap().text().unwrap();
    }

    /// Get the default categories to process document.
    /// # Arguments
    ///
    /// * `return` - A Vector with default categories
    fn get_categories(&self) -> Vec<&str> {
        return vec![
            "Advertising & Marketing",
            "Automotive",
            "Bank Charges & Fees",
            "Legal & Professional Services",
            "Insurance",
            "Meals & Entertainment",
            "Office Supplies & Software",
            "Taxes & Licenses",
            "Travel",
            "Rent & Lease",
            "Repairs & Maintenance",
            "Payroll",
            "Utilities",
            "Job Supplies",
            "Grocery",
        ];
    }

    /// Get list of documents
    ///
    /// * `return` - A JSON String list of processes documents and metadata.
    pub fn get_documents(&self) -> String {
        let endpoint_name: String = "/documents/".to_string();
        let request_arguments = Map::new();
        return self.request(Method::GET, endpoint_name, &request_arguments);
    }

    /// Retrieve document by ID.
    /// # Arguments
    ///
    /// * `document_id` - ID of the document you'd like to retrieve.
    ///
    /// * `return` - A JSON String of data extracted from the Document.
    pub fn get_document(&self, document_id: String) -> String {
        let endpoint_name = format!("/documents/{}/", document_id);
        let mut request_arguments = Map::new();
        request_arguments.insert("id".to_string(), Value::from(&*document_id));
        return self.request(Method::GET, endpoint_name, &request_arguments);
    }

    /// Process a document and extract all the fields from it.
    /// # Arguments
    ///
    /// * `file_path` - Path on disk to a file to submit for data extraction.
    /// * `categories` - Array of categories Veryfi can use to categorize the document.
    /// * `delete_after_processing` - Delete this document from Veryfi after data has been extracted.
    /// * `additional_request_parameters` - Map with additional request parameters. Insert `thinking` as `"light"` or `"deep"` (slower) to run an extra LLM pass on the line items; leave it out to turn it off. Needs thinking mode enabled for your account.
    ///
    /// * `return` - A JSON String with data extracted from the document.
    pub fn process_document(
        &self,
        file_path: &str,
        categories: Vec<&str>,
        delete_after_processing: bool,
        additional_parameters: Map<String, Value>,
    ) -> String {
        let endpoint_name = "/documents/".to_string();
        let path = Path::new(file_path);
        let file_name = path.file_name().unwrap().to_string_lossy().to_string();
        let file = File::open(path).unwrap();
        let mut file_reader = BufReader::new(file);
        let mut image_file = Vec::new();
        file_reader.read_to_end(&mut image_file).unwrap();
        let image_data = base64::encode(image_file);
        let mut request_arguments = Map::new();
        request_arguments.insert("file_name".to_string(), Value::from(file_name));
        request_arguments.insert("file_data".to_string(), Value::from(image_data));
        if categories.is_empty() {
            request_arguments.insert("categories".to_string(), Value::from(self.get_categories()));
        } else {
            request_arguments.insert("categories".to_string(), Value::from(categories));
        }
        request_arguments.insert(
            "auto_delete".to_string(),
            Value::from(delete_after_processing),
        );
        request_arguments.extend(additional_parameters);
        return self.request(Method::POST, endpoint_name, &request_arguments);
    }

    /// Process Document from url and extract all the fields from it.
    /// # Arguments
    ///
    /// * `file_url` - Publicly accessible URL to a file, e.g. "https://cdn.example.com/receipt.jpg".
    /// * `categories` - Array of categories to use when categorizing the document.
    /// * `delete_after_processing` - Delete this/these document(s) from Veryfi after data has been extracted.
    /// * `boost_mode` - Flag that tells Veryfi whether boost mode should be enabled. When set to 1, Veryfi will skip data enrichment steps, but will process the document faster.
    /// * `external_id` - Optional custom document identifier. Use this if you would like to assign your own ID to documents.
    /// * `max_pages_to_process` - When sending a long document to Veryfi for processing, this parameter controls how many pages of the document will be read and processed, starting from page 1.
    /// * `additional_request_parameters` - Additional request parameters. Insert `thinking` as `"light"` or `"deep"` (slower) to run an extra LLM pass on the line items; leave it out to turn it off. Needs thinking mode enabled for your account.
    ///
    /// * `return` - A JSON String with data extracted from the document.
    pub fn process_document_url(
        &self,
        file_url: &str,
        categories: Vec<&str>,
        delete_after_processing: bool,
        boost_mode: i32,
        external_id: &str,
        max_pages_to_process: i32,
        file_urls: Vec<&str>,
        additional_parameters: Map<String, Value>,
    ) -> String {
        let endpoint_name: String = "/documents/".to_string();
        let mut request_arguments = Map::new();
        request_arguments.insert(
            "auto_delete".to_string(),
            Value::from(delete_after_processing),
        );
        request_arguments.insert("boost_mode".to_string(), Value::from(boost_mode));
        request_arguments.insert("categories".to_string(), Value::from(categories));
        if !external_id.is_empty() {
            request_arguments.insert("external_id".to_string(), Value::from(external_id));
        }
        request_arguments.insert("file_url".to_string(), Value::from(file_url));
        if !file_urls.is_empty() {
            request_arguments.insert("file_urls".to_string(), Value::from(file_urls));
        }
        if max_pages_to_process > 0 {
            request_arguments.insert(
                "max_pages_to_process".to_string(),
                Value::from(max_pages_to_process),
            );
        }
        request_arguments.extend(additional_parameters);
        return self.request(Method::POST, endpoint_name, &request_arguments);
    }

    /// Update data for a previously processed document, including almost any field like `vendor`, `date`, `notes` and etc.
    /// # Arguments
    ///
    /// * `document_id` - ID of the document you"d like to update.
    /// * `parameters_to_update` - Fields to update.
    ///
    /// * `return` - A JSON String  with updated fields, if fields are writable. Otherwise a document with unchanged fields.
    pub fn update_document(
        &self,
        document_id: &str,
        parameters_to_update: Map<String, Value>,
    ) -> String {
        let endpoint_name = format!("/documents/{}/", document_id);
        return self.request(Method::PUT, endpoint_name, &parameters_to_update);
    }

    /// Delete Document from Veryfi.
    /// # Arguments
    ///
    /// * `document_id` - ID of the document you'd like to delete.
    ///
    /// * `return` A JSON String with response code and a message.
    pub fn delete_document(&self, document_id: &str) -> String {
        let endpoint_name = format!("/documents/{}/", document_id);
        let mut request_arguments = Map::new();
        request_arguments.insert("id".to_string(), Value::from(document_id));
        return self.request(Method::DELETE, endpoint_name, &request_arguments);
    }
}

#[cfg(test)]
mod tests {
    use crate::client::{create_client, create_client_with_custom_api_version};
    use mockito::mock;
    use mockito::Matcher;
    use rand::{distributions::Alphanumeric, Rng};
    use serde_json::{from_str, json, Map, Value};
    use std::path::PathBuf;

    static CLIENT_ID: &str = "client_id";
    static CLIENT_SECRET: &str = "client_secret";
    static USERNAME: &str = "username";
    static API_KEY: &str = "api_key";

    #[test]
    fn test_get_documents() {
        let client = create_client(
            CLIENT_ID.to_string().clone(),
            CLIENT_SECRET.to_string().clone(),
            USERNAME.to_string().clone(),
            API_KEY.to_string().clone(),
        );
        let mock = mock("GET", "/documents/")
            .with_body_from_file(&*format!(
                "{}/resources/getDocuments.json",
                get_cargo_path()
            ))
            .create();
        let response = client.get_documents();
        mock.assert();
        let json_response: Value = from_str(&*response).unwrap();
        assert!(json_response.is_object());
        let json_documents = json_response.get("documents").unwrap();
        assert!(json_documents.is_array());
    }

    #[test]
    fn test_get_document() {
        let client = create_client(
            CLIENT_ID.to_string().clone(),
            CLIENT_SECRET.to_string().clone(),
            USERNAME.to_string().clone(),
            API_KEY.to_string().clone(),
        );
        let id = "23213".to_string();
        let path = &*format!("/documents/{}/", id);
        let mock = mock("GET", path)
            .with_body_from_file(&*format!("{}/resources/getDocument.json", get_cargo_path()))
            .create();
        let response = client.get_document(id);
        mock.assert();
        let json_response: Value = from_str(&*response).unwrap();
        assert!(json_response.is_object());
        let id = json_response.get("id").unwrap();
        assert!(id.is_number());
    }

    #[test]
    fn test_process_document() {
        let file_path = &*format!("{}/resources/receipt.jpg", get_cargo_path());
        let categories = Vec::new();
        let additional_parameters = Map::new();
        let client = create_client(
            CLIENT_ID.to_string().clone(),
            CLIENT_SECRET.to_string().clone(),
            USERNAME.to_string().clone(),
            API_KEY.to_string().clone(),
        );
        let mock = mock("POST", "/documents/")
            .with_body_from_file(&*format!(
                "{}/resources/processDocument.json",
                get_cargo_path()
            ))
            .create();
        let response = client.process_document(file_path, categories, true, additional_parameters);
        mock.assert();
        let json_response: Value = from_str(&*response).unwrap();
        assert!(json_response.is_object());
        let id = json_response.get("id").unwrap();
        assert!(id.is_number());
    }

    #[test]
    fn test_process_document_url() {
        let categories = Vec::new();
        let additional_parameters = Map::new();
        let client = create_client(
            CLIENT_ID.to_string().clone(),
            CLIENT_SECRET.to_string().clone(),
            USERNAME.to_string().clone(),
            API_KEY.to_string().clone(),
        );
        let url = "https://raw.githubusercontent.com/veryfi/veryfi-python/master/tests/assets/receipt_public.jpg";
        let mock = mock("POST", "/documents/")
            .with_body_from_file(&*format!(
                "{}/resources/processDocument.json",
                get_cargo_path()
            ))
            .create();
        let response = client.process_document_url(
            url,
            categories,
            true,
            1,
            "",
            1,
            Vec::new(),
            additional_parameters,
        );
        mock.assert();
        let json_response: Value = from_str(&*response).unwrap();
        assert!(json_response.is_object());
        let id = json_response.get("id").unwrap();
        assert!(id.is_number());
    }

    fn thinking_client() -> crate::client::Client {
        create_client(
            CLIENT_ID.to_string(),
            CLIENT_SECRET.to_string(),
            USERNAME.to_string(),
            API_KEY.to_string(),
        )
    }

    #[test]
    fn test_process_document_sends_thinking() {
        let file_path = &*format!("{}/resources/receipt.jpg", get_cargo_path());
        for mode in ["light", "deep"] {
            let mut additional_parameters = Map::new();
            additional_parameters.insert("thinking".to_string(), Value::from(mode));
            let mock = mock("POST", "/documents/")
                .match_body(Matcher::PartialJson(json!({ "thinking": mode })))
                .with_body("{}")
                .create();
            thinking_client().process_document(file_path, Vec::new(), true, additional_parameters);
            mock.assert();
        }
    }

    #[test]
    fn test_process_document_url_sends_thinking() {
        for mode in ["light", "deep"] {
            let mut additional_parameters = Map::new();
            additional_parameters.insert("thinking".to_string(), Value::from(mode));
            let mock = mock("POST", "/documents/")
                .match_body(Matcher::PartialJson(json!({ "thinking": mode })))
                .with_body("{}")
                .create();
            thinking_client().process_document_url(
                "https://cdn.example.com/receipt.jpg",
                Vec::new(),
                true,
                0,
                "",
                1,
                Vec::new(),
                additional_parameters,
            );
            mock.assert();
        }
    }

    #[test]
    fn test_process_document_without_thinking_does_not_send_it() {
        let file_path = &*format!("{}/resources/receipt.jpg", get_cargo_path());
        let with_thinking = mock("POST", "/documents/")
            .match_body(Matcher::Regex("\"thinking\"".to_string()))
            .with_body("{}")
            .expect(0)
            .create();
        let without_thinking = mock("POST", "/documents/")
            .with_body("{}")
            .expect(1)
            .create();
        thinking_client().process_document(file_path, Vec::new(), true, Map::new());
        with_thinking.assert();
        without_thinking.assert();
    }

    #[test]
    fn test_update_document() {
        let client = create_client(
            CLIENT_ID.to_string().clone(),
            CLIENT_SECRET.to_string().clone(),
            USERNAME.to_string().clone(),
            API_KEY.to_string().clone(),
        );
        let notes = generate_random_string();
        let id = "125661908";
        let mut parameters = Map::new();
        parameters.insert("notes".to_string(), Value::from(notes.clone()));
        let path = &*format!("/documents/{}/", id);
        let mock = mock("PUT", path)
            .with_body_from_file(&*format!(
                "{}/resources/updateDocument.json",
                get_cargo_path()
            ))
            .create();
        let response = client.update_document(id, parameters);
        mock.assert();
        let json_response: Value = from_str(&*response).unwrap();
        assert!(json_response.is_object());
        let id = json_response.get("id").unwrap();
        assert!(id.is_number());
        let response_notes = json_response.get("notes").unwrap();
        assert!(response_notes.is_string());
        assert_eq!(response_notes.as_str().unwrap().to_string().len(), 10);
    }

    #[test]
    fn test_delete_document() {
        let client = create_client(
            CLIENT_ID.to_string().clone(),
            CLIENT_SECRET.to_string().clone(),
            USERNAME.to_string().clone(),
            API_KEY.to_string().clone(),
        );
        let id = "35365";
        let path = &*format!("/documents/{}/", id);
        let mock = mock("DELETE", path)
            .with_body_from_file(&*format!(
                "{}/resources/deleteDocument.json",
                get_cargo_path()
            ))
            .create();
        let response = client.delete_document(&*id);
        mock.assert();
        let json_response: Value = from_str(&*response).unwrap();
        assert!(json_response.is_object());
        let message = json_response.get("message").unwrap();
        assert!(message.is_string());
        assert_eq!(message.as_str().unwrap(), "Document has been deleted");
        let status = json_response.get("status").unwrap();
        assert!(status.is_string());
        assert_eq!(status.as_str().unwrap(), "ok");
    }

    fn client_with_key(username: &str, api_key: &str) -> crate::client::Client {
        create_client(
            CLIENT_ID.to_string(),
            CLIENT_SECRET.to_string(),
            username.to_string(),
            api_key.to_string(),
        )
    }

    #[test]
    fn test_authorization_header_legacy_key() {
        let client = client_with_key(USERNAME, API_KEY);
        assert_eq!(client.authorization_header(), "apikey username:api_key");
    }

    #[test]
    fn test_authorization_header_client_scoped_key() {
        let client = client_with_key("", "vrfk_abc123");
        assert_eq!(client.authorization_header(), "Bearer vrfk_abc123");
        let client = client_with_key(USERNAME, "vrfk_abc123");
        assert_eq!(client.authorization_header(), "Bearer vrfk_abc123");
    }

    #[test]
    fn test_authorization_header_prefix_must_be_at_start() {
        let client = client_with_key(USERNAME, "xvrfk_abc123");
        assert_eq!(
            client.authorization_header(),
            "apikey username:xvrfk_abc123"
        );
        let client = client_with_key(USERNAME, "VRFK_abc123");
        assert_eq!(client.authorization_header(), "apikey username:VRFK_abc123");
    }

    #[test]
    fn test_request_sends_bearer_header_with_client_id_and_signature() {
        let client = client_with_key("", "vrfk_abc123");
        let mock = mock("GET", "/documents/")
            .match_header("Authorization", "Bearer vrfk_abc123")
            .match_header("Client-Id", CLIENT_ID)
            .match_header("X-Veryfi-Request-Signature", Matcher::Any)
            .match_header("X-Veryfi-Request-Timestamp", Matcher::Any)
            .with_body("{}")
            .create();
        client.get_documents();
        mock.assert();
    }

    #[test]
    fn test_request_sends_legacy_header_with_client_id_and_signature() {
        let client = client_with_key(USERNAME, API_KEY);
        let mock = mock("GET", "/documents/")
            .match_header("Authorization", "apikey username:api_key")
            .match_header("Client-Id", CLIENT_ID)
            .match_header("X-Veryfi-Request-Signature", Matcher::Any)
            .match_header("X-Veryfi-Request-Timestamp", Matcher::Any)
            .with_body("{}")
            .create();
        client.get_documents();
        mock.assert();
    }

    fn client_with_version(username: &str, api_key: &str, version: &str) -> crate::client::Client {
        create_client_with_custom_api_version(
            CLIENT_ID.to_string(),
            CLIENT_SECRET.to_string(),
            username.to_string(),
            api_key.to_string(),
            version.to_string(),
        )
    }

    #[test]
    fn test_check_api_version() {
        assert_eq!(
            client_with_version("", "vrfk_abc123", "v7").check_api_version(),
            Err("Client-scoped (vrfk_) API keys only work with API v8")
        );
        assert_eq!(
            client_with_version("", "vrfk_abc123", "v8").check_api_version(),
            Ok(())
        );
        assert_eq!(
            client_with_version(USERNAME, API_KEY, "v7").check_api_version(),
            Ok(())
        );
        assert_eq!(
            client_with_version(USERNAME, "xvrfk_abc123", "v7").check_api_version(),
            Ok(())
        );
    }

    #[test]
    #[should_panic(expected = "Client-scoped (vrfk_) API keys only work with API v8")]
    fn test_bearer_key_with_v7_is_rejected() {
        client_with_version("", "vrfk_abc123", "v7").get_documents();
    }

    #[test]
    fn test_bearer_key_with_v8_works() {
        let mock = mock("GET", "/documents/")
            .match_header("Authorization", "Bearer vrfk_abc123")
            .with_body("{}")
            .create();
        let response = client_with_version("", "vrfk_abc123", "v8").get_documents();
        mock.assert();
        assert_eq!(response, "{}");
    }

    #[test]
    fn test_legacy_key_with_v7_works() {
        let mock = mock("GET", "/documents/")
            .match_header("Authorization", "apikey username:api_key")
            .with_body("{}")
            .create();
        let response = client_with_version(USERNAME, API_KEY, "v7").get_documents();
        mock.assert();
        assert_eq!(response, "{}");
    }

    fn get_cargo_path() -> String {
        return PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .to_str()
            .unwrap()
            .to_string();
    }

    fn generate_random_string() -> String {
        return rand::thread_rng()
            .sample_iter(&Alphanumeric)
            .take(10)
            .map(char::from)
            .collect();
    }
}
