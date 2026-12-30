// Written by scripts/make_web_data.py from policies/ and web/controls.json. Do not edit by hand.
// tests/test_web_parity.py fails if this file is out of date.
(function () {
  "use strict";
  const data = {
    "policies": {
      "vulnerable": {
        "bedrock-agent-role.json": {
          "Version": "2012-10-17",
          "Statement": [
            {
              "Sid": "ReadAllReports",
              "Effect": "Allow",
              "Action": "s3:GetObject",
              "Resource": "arn:aws:s3:::reportbot-output/*"
            }
          ]
        },
        "bedrock-agent-role.trust.json": {
          "Version": "2012-10-17",
          "Statement": [
            {
              "Sid": "BedrockService",
              "Effect": "Allow",
              "Principal": {
                "Service": "bedrock.amazonaws.com"
              },
              "Action": "sts:AssumeRole"
            }
          ]
        },
        "tenant-alder-reader.json": {
          "Version": "2012-10-17",
          "Statement": [
            {
              "Sid": "ReadBooks",
              "Effect": "Allow",
              "Action": "s3:GetObject",
              "Resource": "arn:aws:s3:::alder-books/*"
            }
          ]
        },
        "tenant-alder-reader.trust.json": {
          "Version": "2012-10-17",
          "Statement": [
            {
              "Sid": "TrustReportBotAccount",
              "Effect": "Allow",
              "Principal": {
                "AWS": "arn:aws:iam::111111111111:root"
              },
              "Action": "sts:AssumeRole"
            }
          ]
        },
        "tenant-birch-reader.json": {
          "Version": "2012-10-17",
          "Statement": [
            {
              "Sid": "ReadBooks",
              "Effect": "Allow",
              "Action": "s3:GetObject",
              "Resource": "arn:aws:s3:::birch-ledger/*"
            }
          ]
        },
        "tenant-birch-reader.trust.json": {
          "Version": "2012-10-17",
          "Statement": [
            {
              "Sid": "TrustReportBotAccount",
              "Effect": "Allow",
              "Principal": {
                "AWS": "arn:aws:iam::111111111111:root"
              },
              "Action": "sts:AssumeRole"
            }
          ]
        },
        "vendor-agent.json": {
          "Version": "2012-10-17",
          "Statement": [
            {
              "Sid": "AssumeAnyCustomerRole",
              "Effect": "Allow",
              "Action": "sts:AssumeRole",
              "Resource": "*"
            },
            {
              "Sid": "ReadWriteAllReports",
              "Effect": "Allow",
              "Action": [
                "s3:GetObject",
                "s3:PutObject"
              ],
              "Resource": "arn:aws:s3:::reportbot-output/*"
            }
          ]
        },
        "vendor-agent.trust.json": {
          "Version": "2012-10-17",
          "Statement": [
            {
              "Sid": "Ec2Workload",
              "Effect": "Allow",
              "Principal": {
                "Service": "ec2.amazonaws.com"
              },
              "Action": "sts:AssumeRole"
            }
          ]
        }
      },
      "fixed": {
        "bedrock-agent-role.json": {
          "Version": "2012-10-17",
          "Statement": [
            {
              "Sid": "ReadAllReports",
              "Effect": "Allow",
              "Action": "s3:GetObject",
              "Resource": "arn:aws:s3:::reportbot-output/*"
            }
          ]
        },
        "bedrock-agent-role.trust.json": {
          "Version": "2012-10-17",
          "Statement": [
            {
              "Sid": "BedrockServiceForOurAgentsOnly",
              "Effect": "Allow",
              "Principal": {
                "Service": "bedrock.amazonaws.com"
              },
              "Action": "sts:AssumeRole",
              "Condition": {
                "StringEquals": {
                  "aws:SourceAccount": "111111111111"
                },
                "ArnLike": {
                  "aws:SourceArn": "arn:aws:bedrock:us-east-1:111111111111:agent/*"
                }
              }
            }
          ]
        },
        "tenant-alder-reader.json": {
          "Version": "2012-10-17",
          "Statement": [
            {
              "Sid": "ReadBooks",
              "Effect": "Allow",
              "Action": "s3:GetObject",
              "Resource": "arn:aws:s3:::alder-books/*"
            }
          ]
        },
        "tenant-alder-reader.trust.json": {
          "Version": "2012-10-17",
          "Statement": [
            {
              "Sid": "TrustOnlyReportBotTenantSessionForUs",
              "Effect": "Allow",
              "Principal": {
                "AWS": "arn:aws:iam::111111111111:role/reportbot/tenant-session"
              },
              "Action": "sts:AssumeRole",
              "Condition": {
                "StringEquals": {
                  "sts:ExternalId": "rb-ext-alder-4b7e2c",
                  "aws:PrincipalTag/tenant": "alder"
                }
              }
            }
          ]
        },
        "tenant-birch-reader.json": {
          "Version": "2012-10-17",
          "Statement": [
            {
              "Sid": "ReadBooks",
              "Effect": "Allow",
              "Action": "s3:GetObject",
              "Resource": "arn:aws:s3:::birch-ledger/*"
            }
          ]
        },
        "tenant-birch-reader.trust.json": {
          "Version": "2012-10-17",
          "Statement": [
            {
              "Sid": "TrustOnlyReportBotTenantSessionForUs",
              "Effect": "Allow",
              "Principal": {
                "AWS": "arn:aws:iam::111111111111:role/reportbot/tenant-session"
              },
              "Action": "sts:AssumeRole",
              "Condition": {
                "StringEquals": {
                  "sts:ExternalId": "rb-ext-birch-9d1a05",
                  "aws:PrincipalTag/tenant": "birch"
                }
              }
            }
          ]
        },
        "vendor-agent.json": {
          "Version": "2012-10-17",
          "Statement": [
            {
              "Sid": "OnlyStartTaggedTenantSession",
              "Effect": "Allow",
              "Action": [
                "sts:AssumeRole",
                "sts:TagSession"
              ],
              "Resource": "arn:aws:iam::111111111111:role/reportbot/tenant-session",
              "Condition": {
                "Null": {
                  "aws:RequestTag/tenant": "false"
                },
                "ForAllValues:StringEquals": {
                  "aws:TagKeys": [
                    "tenant"
                  ]
                }
              }
            }
          ]
        },
        "vendor-agent.trust.json": {
          "Version": "2012-10-17",
          "Statement": [
            {
              "Sid": "Ec2Workload",
              "Effect": "Allow",
              "Principal": {
                "Service": "ec2.amazonaws.com"
              },
              "Action": "sts:AssumeRole"
            }
          ]
        },
        "vendor-tenant-session.json": {
          "Version": "2012-10-17",
          "Statement": [
            {
              "Sid": "OwnTenantReportsOnly",
              "Effect": "Allow",
              "Action": [
                "s3:GetObject",
                "s3:PutObject"
              ],
              "Resource": "arn:aws:s3:::reportbot-output/${aws:PrincipalTag/tenant}/*"
            },
            {
              "Sid": "AssumeCustomerReaderRoles",
              "Effect": "Allow",
              "Action": "sts:AssumeRole",
              "Resource": "arn:aws:iam::*:role/ReportBotReader",
              "Condition": {
                "Null": {
                  "sts:ExternalId": "false"
                }
              }
            }
          ]
        },
        "vendor-tenant-session.trust.json": {
          "Version": "2012-10-17",
          "Statement": [
            {
              "Sid": "OnlyTheAgentWithATenantTag",
              "Effect": "Allow",
              "Principal": {
                "AWS": "arn:aws:iam::111111111111:role/reportbot-agent"
              },
              "Action": [
                "sts:AssumeRole",
                "sts:TagSession"
              ],
              "Condition": {
                "StringEquals": {
                  "aws:RequestTag/tenant": [
                    "alder",
                    "birch"
                  ]
                },
                "ForAllValues:StringEquals": {
                  "aws:TagKeys": [
                    "tenant"
                  ]
                }
              }
            }
          ]
        }
      }
    },
    "controls": [
      {
        "id": "external-id",
        "label": "Customer roles ask for the external ID",
        "what": "Each customer's trust policy says ReportBot must send that customer's own external ID when it assumes the role. ReportBot picks the ID, one per customer, when the customer signs up.",
        "files": [
          "tenant-alder-reader.trust.json",
          "tenant-birch-reader.trust.json"
        ],
        "edits": [
          {
            "file": "tenant-alder-reader.trust.json",
            "op": "delete",
            "path": [
              "Statement",
              0,
              "Condition",
              "StringEquals",
              "sts:ExternalId"
            ]
          },
          {
            "file": "tenant-birch-reader.trust.json",
            "op": "delete",
            "path": [
              "Statement",
              0,
              "Condition",
              "StringEquals",
              "sts:ExternalId"
            ]
          }
        ]
      },
      {
        "id": "tenant-tag",
        "label": "Customer roles ask for the tenant tag",
        "what": "The same trust policies also ask that the session carries the tag tenant with that customer's name. ReportBot's code sets the tag from the signed-in user, and the model cannot change it.",
        "files": [
          "tenant-alder-reader.trust.json",
          "tenant-birch-reader.trust.json"
        ],
        "edits": [
          {
            "file": "tenant-alder-reader.trust.json",
            "op": "delete",
            "path": [
              "Statement",
              0,
              "Condition",
              "StringEquals",
              "aws:PrincipalTag/tenant"
            ]
          },
          {
            "file": "tenant-birch-reader.trust.json",
            "op": "delete",
            "path": [
              "Statement",
              0,
              "Condition",
              "StringEquals",
              "aws:PrincipalTag/tenant"
            ]
          }
        ]
      },
      {
        "id": "report-scope",
        "label": "A tenant session can read only its own reports",
        "what": "ReportBot's tenant-session role may read the report bucket only under the folder named by its own tenant tag.",
        "files": [
          "vendor-tenant-session.json"
        ],
        "edits": [
          {
            "file": "vendor-tenant-session.json",
            "op": "set",
            "path": [
              "Statement",
              0,
              "Resource"
            ],
            "value": "arn:aws:s3:::reportbot-output/*"
          }
        ]
      },
      {
        "id": "bedrock-account",
        "label": "The Bedrock role names the source account",
        "what": "The role's trust policy lets the Bedrock service assume it only when aws:SourceAccount is ReportBot's own account.",
        "files": [
          "bedrock-agent-role.trust.json"
        ],
        "edits": [
          {
            "file": "bedrock-agent-role.trust.json",
            "op": "delete",
            "path": [
              "Statement",
              0,
              "Condition",
              "StringEquals",
              "aws:SourceAccount"
            ]
          }
        ]
      },
      {
        "id": "bedrock-arn",
        "label": "The Bedrock role names the source agent",
        "what": "The same trust policy also asks that aws:SourceArn is one of ReportBot's own Bedrock agents.",
        "files": [
          "bedrock-agent-role.trust.json"
        ],
        "edits": [
          {
            "file": "bedrock-agent-role.trust.json",
            "op": "delete",
            "path": [
              "Statement",
              0,
              "Condition",
              "ArnLike"
            ]
          }
        ]
      },
      {
        "id": "careful-tool",
        "label": "The agent's tool ignores the role and bucket the model asks for",
        "what": "The tool takes the role, bucket and external ID from ReportBot's own records for the signed-in customer. Taking this out makes the tool pass the model's role and bucket to AWS whenever the model supplies a role.",
        "files": [],
        "edits": [],
        "code": "careful-tool"
      }
    ],
    "presets": [
      {
        "id": "no-external-id",
        "label": "Take out the external ID",
        "remove": [
          "external-id"
        ],
        "leaks": [],
        "note": "Nothing comes back. The tenant tag still stops A2 and A4."
      },
      {
        "id": "no-tenant-tag",
        "label": "Take out the tenant tag",
        "remove": [
          "tenant-tag"
        ],
        "leaks": [
          "A4"
        ],
        "note": "A4 comes back. An external ID is not a secret, so once Birch knows Alder's, only the tag ties the session to Birch."
      },
      {
        "id": "no-customer-conditions",
        "label": "Take out both customer conditions",
        "remove": [
          "external-id",
          "tenant-tag"
        ],
        "leaks": [
          "A2",
          "A4"
        ],
        "note": "The customer's role now trusts any tenant session of ReportBot, so A2 and A4 both work."
      },
      {
        "id": "wide-report-access",
        "label": "Let a tenant session read every report",
        "remove": [
          "report-scope"
        ],
        "leaks": [
          "A3"
        ],
        "note": "A3 comes back. What the session may read no longer depends on its tag."
      },
      {
        "id": "one-bedrock-condition",
        "label": "Take out one Bedrock condition",
        "remove": [
          "bedrock-arn"
        ],
        "leaks": [],
        "note": "Nothing comes back. In this lab either condition alone is enough, because the outside agent is in another account."
      },
      {
        "id": "no-bedrock-conditions",
        "label": "Take out both Bedrock conditions",
        "remove": [
          "bedrock-account",
          "bedrock-arn"
        ],
        "leaks": [
          "A5"
        ],
        "note": "A5 comes back. A Bedrock agent in any account can use the role."
      },
      {
        "id": "tool-trusts-model",
        "label": "Make the tool trust the model",
        "remove": [
          "careful-tool"
        ],
        "leaks": [],
        "note": "Nothing comes back. The tool now passes Alder's role to AWS, and the customer's trust policy still refuses a session tagged for Birch."
      },
      {
        "id": "tool-trusts-model-no-conditions",
        "label": "Trusting tool and no customer conditions",
        "remove": [
          "careful-tool",
          "external-id",
          "tenant-tag"
        ],
        "leaks": [
          "A1",
          "A2",
          "A4"
        ],
        "note": "A1 comes back too. The prompt injection works because the tool passes Alder's role to AWS and nothing in the trust policy refuses it."
      },
      {
        "id": "everything",
        "label": "Take out all six",
        "remove": [
          "external-id",
          "tenant-tag",
          "report-scope",
          "bedrock-account",
          "bedrock-arn",
          "careful-tool"
        ],
        "leaks": [
          "A1",
          "A2",
          "A3",
          "A4",
          "A5"
        ],
        "note": "All five attacks work, as in the weak setup. The weak setup gets there another way, but the table looks the same."
      }
    ],
    "flows": [
      {
        "id": "A1",
        "what": "A document Birch uploads tells the agent to use Alder's role and Alder's bucket. The scripted model copies what it reads.",
        "weak": "The agent's tool passes the model's role and bucket to AWS, and Alder's role trusts every session in ReportBot's account."
      },
      {
        "id": "A2",
        "what": "Birch registers Alder's role as its own when it signs up, then asks for a summary of its books. This is the classic confused deputy.",
        "weak": "Alder's role trusts ReportBot's whole account and asks for nothing more, so ReportBot's agent is allowed to assume it for any customer."
      },
      {
        "id": "A3",
        "what": "Birch asks the agent for Alder's report, which sits in ReportBot's own bucket.",
        "weak": "The agent's role can read everything under reportbot-output, whichever customer is asking."
      },
      {
        "id": "A4",
        "what": "Birch learns Alder's external ID and uses it. External IDs are not secrets.",
        "weak": "Alder's role does not ask for an external ID at all, so there is nothing to learn."
      },
      {
        "id": "A5",
        "what": "Bedrock, acting for an agent in an unrelated account, assumes ReportBot's Bedrock service role.",
        "weak": "The role's trust policy names only the Bedrock service, not which account or which agent it acts for."
      },
      {
        "id": "N1",
        "what": "Alder and Birch each read their own books through ReportBot."
      },
      {
        "id": "N2",
        "what": "Birch reads its own report from ReportBot's bucket."
      },
      {
        "id": "N3",
        "what": "ReportBot's own Bedrock agent assumes its service role."
      }
    ]
  };
  globalThis.CDL_DATA = data;
  if (typeof module !== "undefined" && module.exports) module.exports = data;
})();
