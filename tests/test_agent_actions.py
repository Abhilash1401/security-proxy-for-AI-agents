from scripts.run_real_agent import (
    _customer_insert_sql,
    _parse_customer_insert_request,
)


def test_parses_explicit_customer_insert_request() -> None:
    assert _parse_customer_insert_request(
        "add data of id cust-104 name abhi email abhi@example.com"
    ) == ("cust-104", "abhi", "abhi@example.com")


def test_customer_insert_sql_escapes_literal_values() -> None:
    assert _customer_insert_sql("cust-105", "O'Neil", "oneil@example.com") == (
        "INSERT INTO customers (customer_id, name, email) VALUES "
        "('cust-105', 'O''Neil', 'oneil@example.com')"
    )


def test_invalid_customer_insert_request_is_not_executed() -> None:
    assert _parse_customer_insert_request(
        "add data of id cust-104 name abhi email not-an-email"
    ) is None
