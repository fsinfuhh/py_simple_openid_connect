from base64 import b64encode

import pytest
import requests
from furl import Query

from simple_openid_connect.client_authentication import ClientSecretBasicAuth, NoneAuth


@pytest.fixture
def mock_empty_response(response_mock):
    response_mock.get(url="https://example.com")


def test_none_auth(mock_empty_response):
    # arrange
    auth = NoneAuth("test-id")

    # act
    response = requests.get("https://example.com", auth=auth)

    # assert
    assert "Authorization" not in response.request.headers


def test_client_secret_basic_auth(mock_empty_response):
    # arrange
    auth = ClientSecretBasicAuth("test-id", "foobar123")

    # act
    response = requests.get("https://example.com", auth=auth)

    # assert
    assert (
        response.request.headers["Authorization"]
        == f"Basic {b64encode(b':'.join(['test-id'.encode('ASCII'), 'foobar123'.encode('ASCII')])).decode('ASCII')}"
    )


@pytest.fixture
def mock_empty_post_response(response_mock):
    response_mock.post(url="https://example.com")


def test_none_auth_urlencoded(mock_empty_post_response):
    # arrange
    auth = NoneAuth("test-id")

    # act
    response = requests.post(
        "https://example.com",
        auth=auth,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        data="a=1",
    )

    # assert
    assert "Authorization" not in response.request.headers
    assert isinstance(response.request.body, str)
    assert Query(response.request.body).params == {"a": "1", "client_id": "test-id"}


def test_client_secret_basic_auth_urlencoded(mock_empty_post_response):
    # arrange
    auth = ClientSecretBasicAuth("test-id", "foobar123")

    # act
    response = requests.post(
        "https://example.com",
        auth=auth,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        data="a=1",
    )

    # assert
    assert (
        response.request.headers["Authorization"]
        == f"Basic {b64encode(b':'.join(['test-id'.encode('ASCII'), 'foobar123'.encode('ASCII')])).decode('ASCII')}"
    )
    assert isinstance(response.request.body, str)
    # client_id is not added. Okta refuses requests where client_id is provided in POST body AND as username of basic authentication.
    assert Query(response.request.body).params == {"a": "1"}
