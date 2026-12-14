use crate::client::Client;
use std::time::Duration;

/// Create a client with default api key (v8).
/// # Arguments
///
/// * `client_id` - Client id provided by Veryfi.
/// * `client_secret` - Client secret provided by Veryfi.
/// * `username` - Username provided by Veryfi. Pass an empty string for client-scoped (`vrfk_`) keys.
/// * `api_key` - Api key provided by Veryfi. Keys starting with `vrfk_` are client-scoped and sent
///   as `Authorization: Bearer <key>`; other keys are sent as `Authorization: apikey <username>:<key>`.
///
/// * `return` - A veryfi::client::Client object to call Veryfi API.
///
/// # Example
///
/// ```
/// use veryfi::client::create_client;
///
/// let client_id = "your_client_id".to_string();
/// let client_secret = "your_client_secret".to_string();
/// let username = "your_username".to_string();
/// let api_key = "your_api_key".to_string();
/// let client = create_client(client_id, client_secret, username, api_key);
///
/// // Client-scoped key (recommended): no username needed.
/// let client = create_client(
///     "your_client_id".to_string(),
///     "your_client_secret".to_string(),
///     String::new(),
///     "vrfk_your_client_scoped_key".to_string(),
/// );
/// ```
pub fn create_client(
    client_id: String,
    client_secret: String,
    username: String,
    api_key: String,
) -> Client {
    let api_version = "v8".to_string();
    return create_client_with_custom_api_version(
        client_id,
        client_secret,
        username,
        api_key,
        api_version,
    );
}

/// Create a client with custom api key.
/// # Arguments
///
/// * `client_id` - Client id provided by Veryfi.
/// * `client_secret` - Client secret provided by Veryfi.
/// * `username` - Username provided by Veryfi. Pass an empty string for client-scoped (`vrfk_`) keys.
/// * `api_key` - Api key provided by Veryfi. Keys starting with `vrfk_` are sent as `Authorization: Bearer <key>`.
/// * `api_version` - Api version to use Veryfi. Client-scoped (`vrfk_`) keys only work with `v8`.
///
/// * `return` - A veryfi::client::Client object to call Veryfi API.
///
/// # Panics
///
/// Requests made by the returned client panic, without sending anything, if `api_key` is a
/// client-scoped (`vrfk_`) key and `api_version` is not `v8`, or if the route does not accept
/// client-scoped keys.
pub fn create_client_with_custom_api_version(
    client_id: String,
    client_secret: String,
    username: String,
    api_key: String,
    api_version: String,
) -> Client {
    let url = "https://api.veryfi.com/api/".to_string();
    let api_timeout = Duration::from_secs(120);
    let client = Client {
        client_id,
        client_secret,
        username,
        api_key,
        url,
        api_version,
        api_timeout,
    };
    return client;
}
