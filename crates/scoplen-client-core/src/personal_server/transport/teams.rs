// SPDX-License-Identifier: Apache-2.0
//! Explicit authenticated team exchanges; no redirect, cookie, or automatic retry.

use reqwest::{Method, header};
use scoplen_api::krl::{MAX_USER_CA_KRL_BYTES, USER_CA_KRL_CONTENT_TYPE};
use scoplen_api::organization::{MAX_ORGANIZATION_PROBLEM_BYTES, MAX_ORGANIZATION_RESOURCE_BYTES};
use scoplen_crypto::{DpopProof, SecretVec, validate_server_origin};
use uuid::Uuid;

use super::{Response, Transport, read_body};
use crate::personal_server::PersonalServerError;

enum TeamBody {
    Json(usize),
    UserCaKrl,
}

impl Transport {
    pub(in crate::personal_server) async fn team_krl(
        &self,
        origin: &str,
        path: &str,
        access: &str,
        proof: &DpopProof,
    ) -> Result<Response, PersonalServerError> {
        self.team_request(
            origin,
            path,
            Method::GET,
            None,
            access,
            proof,
            None,
            None,
            TeamBody::UserCaKrl,
        )
        .await
    }

    pub(in crate::personal_server) async fn team_get(
        &self,
        origin: &str,
        path: &str,
        access: &str,
        proof: &DpopProof,
        limit: usize,
    ) -> Result<Response, PersonalServerError> {
        self.team_exchange(origin, path, Method::GET, None, access, proof, None, None, limit).await
    }

    pub(in crate::personal_server) async fn team_create(
        &self,
        origin: &str,
        body: &[u8],
        operation_id: Uuid,
        access: &str,
        proof: &DpopProof,
    ) -> Result<Response, PersonalServerError> {
        self.team_exchange(
            origin,
            "/api/v1/orgs",
            Method::POST,
            Some(body),
            access,
            proof,
            Some(operation_id),
            None,
            MAX_ORGANIZATION_RESOURCE_BYTES,
        )
        .await
    }

    pub(in crate::personal_server) async fn team_update(
        &self,
        origin: &str,
        path: &str,
        body: &[u8],
        etag: &str,
        access: &str,
        proof: &DpopProof,
    ) -> Result<Response, PersonalServerError> {
        self.team_exchange(
            origin,
            path,
            Method::PATCH,
            Some(body),
            access,
            proof,
            None,
            Some(etag),
            MAX_ORGANIZATION_RESOURCE_BYTES,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::personal_server) async fn team_exchange(
        &self,
        origin: &str,
        path: &str,
        method: Method,
        body: Option<&[u8]>,
        access: &str,
        proof: &DpopProof,
        operation_id: Option<Uuid>,
        etag: Option<&str>,
        limit: usize,
    ) -> Result<Response, PersonalServerError> {
        self.team_request(
            origin,
            path,
            method,
            body,
            access,
            proof,
            operation_id,
            etag,
            TeamBody::Json(limit),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn team_request(
        &self,
        origin: &str,
        path: &str,
        method: Method,
        body: Option<&[u8]>,
        access: &str,
        proof: &DpopProof,
        operation_id: Option<Uuid>,
        etag: Option<&str>,
        expected: TeamBody,
    ) -> Result<Response, PersonalServerError> {
        let (accept, limit) = match expected {
            TeamBody::Json(limit) => ("application/json", limit),
            TeamBody::UserCaKrl => (USER_CA_KRL_CONTENT_TYPE, MAX_USER_CA_KRL_BYTES),
        };
        validate_server_origin(origin).map_err(|_| PersonalServerError::Identity)?;
        let authorization = zeroize::Zeroizing::new(format!("DPoP {access}"));
        let mut authorization = header::HeaderValue::from_str(&authorization)
            .map_err(|_| PersonalServerError::Identity)?;
        authorization.set_sensitive(true);
        let mut dpop = header::HeaderValue::from_str(proof.as_str())
            .map_err(|_| PersonalServerError::Identity)?;
        dpop.set_sensitive(true);
        let mut request = self
            .sync_client
            .request(method, format!("{origin}{path}"))
            .version(reqwest::Version::HTTP_2)
            .header(header::AUTHORIZATION, authorization)
            .header("DPoP", dpop)
            .header(header::ACCEPT, accept)
            .header(header::ACCEPT_ENCODING, "identity");
        if let Some(body) = body {
            request = request
                .header(header::CONTENT_TYPE, "application/json")
                .body(bytes::Bytes::from_owner(SecretVec::new(body.to_vec())));
        }
        if let Some(operation_id) = operation_id {
            request = request.header("Idempotency-Key", operation_id.to_string());
        }
        if let Some(etag) = etag {
            request = request.header(header::IF_MATCH, etag);
        }
        let response = request.send().await.map_err(|error| {
            if error.is_connect() && !error.is_timeout() {
                PersonalServerError::ConnectionBeforeRequest
            } else {
                PersonalServerError::Network
            }
        })?;
        let single = |name: &str| {
            let mut values = response.headers().get_all(name).iter();
            let value = values.next()?.to_str().ok()?;
            values.next().is_none().then_some(value)
        };
        let content_type = single("content-type");
        let problem_json = matches!(
            content_type,
            Some("application/problem+json" | "application/problem+json; charset=utf-8")
        );
        if response.version() != reqwest::Version::HTTP_2
            || response.status().is_redirection()
            || response.headers().contains_key(header::SET_COOKIE)
            || response.headers().contains_key(header::AGE)
            || response.headers().contains_key(header::CONTENT_ENCODING)
            || single("cache-control") != Some("no-store")
            || single("pragma") != Some("no-cache")
            || single("x-request-id").is_none_or(str::is_empty)
            || if !response.status().is_success() {
                !problem_json
            } else if matches!(expected, TeamBody::UserCaKrl) {
                response.status() != reqwest::StatusCode::OK
                    || content_type != Some(USER_CA_KRL_CONTENT_TYPE)
            } else if response.status() == reqwest::StatusCode::NO_CONTENT {
                response.headers().contains_key(header::CONTENT_TYPE)
                    && !matches!(
                        content_type,
                        Some("application/json" | "application/json; charset=utf-8")
                    )
            } else {
                !matches!(
                    content_type,
                    Some("application/json" | "application/json; charset=utf-8")
                )
            }
        {
            return Err(PersonalServerError::InvalidResponse);
        }
        let status = response.status().as_u16();
        let etag = single("etag").map(str::to_owned);
        let cache_control = single("cache-control").map(str::to_owned);
        let pragma = single("pragma").map(str::to_owned);
        let limit =
            if response.status().is_success() { limit } else { MAX_ORGANIZATION_PROBLEM_BYTES };
        let response_body = read_body(response, limit).await?;
        if status == 204 && !response_body.as_bytes().is_empty() {
            return Err(PersonalServerError::InvalidResponse);
        }
        let response = Response {
            status,
            body: response_body,
            etag,
            cache_control,
            pragma,
            problem_json,
            problem_cbor: false,
            date: None,
            refresh_protocol: false,
            nonce: None,
            retry_after: None,
        };
        #[cfg(all(test, feature = "live-server-integration"))]
        if self.discard_import_reply(path, body, &response) {
            return Err(PersonalServerError::Network);
        }
        Ok(response)
    }

    #[cfg(all(test, feature = "live-server-integration"))]
    fn discard_import_reply(&self, path: &str, body: Option<&[u8]>, response: &Response) -> bool {
        use scoplen_api::inventory_import::{InventoryImportRequest, InventoryImportResult};
        use std::sync::atomic::Ordering;
        if !self.discard_next_import_reply.load(Ordering::SeqCst) || response.status != 201 {
            return false;
        }
        let Some(organization) = path
            .strip_prefix("/api/v1/orgs/")
            .and_then(|path| path.strip_suffix("/inventory/imports"))
        else {
            return false;
        };
        if !Uuid::parse_str(organization)
            .is_ok_and(|id| id.get_version_num() == 7 && id.to_string() == organization)
        {
            return false;
        }
        let Some(request) = body.and_then(|body| InventoryImportRequest::from_json(body).ok())
        else {
            return false;
        };
        if InventoryImportResult::from_http_json(
            response.body.as_bytes(),
            response.cache_control.as_deref(),
            response.pragma.as_deref(),
            &request,
        )
        .is_err()
        {
            return false;
        }
        self.discard_next_import_reply.swap(false, Ordering::SeqCst)
    }
}
