# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0

"""Stand-in for botocore.exceptions with the same ClientError constructor as the real library."""


class BotoCoreError(Exception):
    pass


class ClientError(Exception):
    """
    Same shape as botocore.exceptions.ClientError: ClientError(error_response, operation_name)
    with error_response = {"Error": {"Code": ..., "Message": ...}}.
    """

    def __init__(self, error_response, operation_name):
        self.response = error_response
        self.operation_name = operation_name
        error = error_response.get("Error", {})
        super().__init__(
            f"An error occurred ({error.get('Code', 'Unknown')}) when calling the "
            f"{operation_name} operation: {error.get('Message', 'Unknown')}"
        )
