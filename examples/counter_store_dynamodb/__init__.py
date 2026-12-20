"""Example: counter_store_dynamodb -- a budget counter store on DynamoDB. See this package's README.

Sample code, not a shipped backend: nothing here is registered through an entry point, and
importing this package needs ``boto3``.
"""

from examples.counter_store_dynamodb.store import DynamoDBCounterStore, create_counter_table

__all__ = ["DynamoDBCounterStore", "create_counter_table"]
