# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0

"""Stand-in for botocore.config.Config: stores the options and does nothing with them."""


class Config:
    def __init__(self, **kwargs):
        self.options = kwargs
        for key, value in kwargs.items():
            setattr(self, key, value)
