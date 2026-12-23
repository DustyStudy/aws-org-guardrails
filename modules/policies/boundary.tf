# Permissions boundary for principals that application teams and pipelines
# create in their own accounts.
#
# The boundary allows everything and then removes the paths to privilege
# escalation. Identity policies still decide what a principal can actually
# do; the boundary only caps it. No ARN contains a literal account ID, so
# one rendered document works in every member account:
#
# * Resource and NotResource ARNs use "*" for the account. IAM API calls only
#   ever act on the caller's own account, so this matches exactly the same
#   resources. (IAM's CreatePolicy rejects a policy variable in the account
#   field of a resource ARN with "failed legacy parsing", even though IAM
#   Access Analyzer and the policy simulator accept it.)
# * The iam:PermissionsBoundary condition needs the exact ARN, and policy
#   variables are allowed in condition values, so it uses
#   ${aws:PrincipalAccount}.

locals {
  boundary_path_and_name = "policy${var.boundary_policy_path}${var.boundary_policy_name}"

  boundary_arn           = "arn:${local.p}:iam::*:${local.boundary_path_and_name}"
  boundary_condition_arn = "arn:${local.p}:iam::$${aws:PrincipalAccount}:${local.boundary_path_and_name}"
  delegated_arn          = "arn:${local.p}:iam::*:role${var.delegated_role_path}*"
  delegated_user_arn     = "arn:${local.p}:iam::*:user${var.delegated_role_path}*"
  delegated_policy_arn   = "arn:${local.p}:iam::*:policy${var.delegated_role_path}*"
  slr_arns = [
    for service in var.service_linked_role_services :
    "arn:${local.p}:iam::*:role/aws-service-role/${service}/*"
  ]

  # Actions that change what a role, user or policy can do.
  policy_grant_actions = [
    "iam:AttachRolePolicy",
    "iam:AttachUserPolicy",
    "iam:CreatePolicyVersion",
    "iam:PutRolePolicy",
    "iam:PutUserPolicy",
  ]

  boundary_statements = [
    {
      # A boundary is a ceiling, not a grant, so a broad Allow is safe here:
      # the Deny statements below carve out the escalation paths. PassRole,
      # service-linked role creation and granting policies are left out of the
      # broad Allow and granted on scoped resources instead, so the Allow is
      # safe on its own and IAM Access Analyzer reports no findings for it.
      Sid       = "AllowWithinBoundary"
      Effect    = "Allow"
      NotAction = concat(["iam:PassRole", "iam:CreateServiceLinkedRole"], local.policy_grant_actions)
      Resource  = "*"
    },
    {
      Sid      = "AllowPolicyGrantsOnDelegatedPath"
      Effect   = "Allow"
      Action   = local.policy_grant_actions
      Resource = [local.delegated_arn, local.delegated_user_arn, local.delegated_policy_arn]
    },
    {
      Sid      = "AllowPassDelegatedRoles"
      Effect   = "Allow"
      Action   = "iam:PassRole"
      Resource = local.delegated_arn
    },
    {
      Sid      = "AllowServiceLinkedRoles"
      Effect   = "Allow"
      Action   = "iam:CreateServiceLinkedRole"
      Resource = local.slr_arns
    },
    {
      # A principal inside the boundary can only create principals that are
      # also inside it, so the boundary cannot be escaped by making a new role.
      Sid    = "DenyPrincipalsWithoutThisBoundary"
      Effect = "Deny"
      Action = [
        "iam:CreateRole",
        "iam:CreateUser",
        "iam:PutRolePermissionsBoundary",
        "iam:PutUserPermissionsBoundary",
      ]
      Resource = "*"
      Condition = {
        StringNotEquals = { "iam:PermissionsBoundary" = local.boundary_condition_arn }
      }
    },
    {
      # The path checks below let a role or user that an unbounded pipeline
      # put under the delegated path be changed. Without this, a bounded
      # principal could grant it AdministratorAccess and rewrite its trust.
      # PassRole and the user credential actions (CreateAccessKey,
      # CreateLoginProfile, ...) have no iam:PermissionsBoundary key, so only
      # bounded principals may live under the delegated path.
      Sid    = "DenyPolicyChangesOnUnboundedPrincipals"
      Effect = "Deny"
      Action = [
        "iam:AttachRolePolicy",
        "iam:AttachUserPolicy",
        "iam:DeleteRolePolicy",
        "iam:DeleteUserPolicy",
        "iam:DetachRolePolicy",
        "iam:DetachUserPolicy",
        "iam:PutRolePolicy",
        "iam:PutUserPolicy",
        "iam:UpdateAssumeRolePolicy",
      ]
      Resource = "*"
      Condition = {
        StringNotEquals = { "iam:PermissionsBoundary" = local.boundary_condition_arn }
      }
    },
    {
      Sid    = "DenyBoundaryRemoval"
      Effect = "Deny"
      Action = [
        "iam:DeleteRolePermissionsBoundary",
        "iam:DeleteUserPermissionsBoundary",
      ]
      Resource = "*"
    },
    {
      Sid    = "DenyBoundaryPolicyChanges"
      Effect = "Deny"
      Action = [
        "iam:CreatePolicyVersion",
        "iam:DeletePolicy",
        "iam:DeletePolicyVersion",
        "iam:SetDefaultPolicyVersion",
      ]
      Resource = local.boundary_arn
    },
    {
      # Roles outside the delegated path (admin roles, security tooling) can
      # be neither changed nor handed to a service via PassRole. Swapping
      # their boundary for this one would widen a stricter one.
      # UpdateRole can raise an admin role's maximum session duration, and
      # tags can feed ABAC conditions in other policies.
      Sid    = "DenyRoleChangesOutsideDelegatedPath"
      Effect = "Deny"
      Action = [
        "iam:AttachRolePolicy",
        "iam:CreateRole",
        "iam:DeleteRole",
        "iam:DeleteRolePolicy",
        "iam:DetachRolePolicy",
        "iam:PassRole",
        "iam:PutRolePermissionsBoundary",
        "iam:PutRolePolicy",
        "iam:TagRole",
        "iam:UntagRole",
        "iam:UpdateAssumeRolePolicy",
        "iam:UpdateRole",
      ]
      NotResource = local.delegated_arn
    },
    {
      # Without this, a bounded principal could hand itself the rights of an
      # existing IAM user that has no boundary: attach a policy to it, mint
      # its access keys or console password, or move it into the delegated
      # path with UpdateUser (authorized against its current path).
      Sid    = "DenyUserChangesOutsideDelegatedPath"
      Effect = "Deny"
      Action = [
        "iam:AttachUserPolicy",
        "iam:CreateAccessKey",
        "iam:CreateLoginProfile",
        "iam:CreateServiceSpecificCredential",
        "iam:CreateUser",
        "iam:DeactivateMFADevice",
        "iam:DeleteUser",
        "iam:DeleteUserPolicy",
        "iam:DetachUserPolicy",
        "iam:PutUserPermissionsBoundary",
        "iam:PutUserPolicy",
        "iam:ResetServiceSpecificCredential",
        "iam:UpdateAccessKey",
        "iam:UpdateLoginProfile",
        "iam:UpdateUser",
        "iam:UploadSSHPublicKey",
        "iam:UploadSigningCertificate",
      ]
      NotResource = local.delegated_user_arn
    },
    {
      # Group changes are authorized against the group only, so a path
      # check cannot stop an unbounded user being added to a group the
      # principal then grants anything. Group administration stays with
      # the platform team.
      Sid    = "DenyGroupChanges"
      Effect = "Deny"
      Action = [
        "iam:AddUserToGroup",
        "iam:AttachGroupPolicy",
        "iam:CreateGroup",
        "iam:DeleteGroupPolicy",
        "iam:DetachGroupPolicy",
        "iam:PutGroupPolicy",
        "iam:UpdateGroup",
      ]
      Resource = "*"
    },
    {
      # A new default version of a customer managed policy changes every
      # role, user and group it is attached to, including admin roles.
      Sid    = "DenyPolicyChangesOutsideDelegatedPath"
      Effect = "Deny"
      Action = [
        "iam:CreatePolicyVersion",
        "iam:DeletePolicy",
        "iam:DeletePolicyVersion",
        "iam:SetDefaultPolicyVersion",
      ]
      NotResource = local.delegated_policy_arn
    },
    {
      # Admin roles trust existing SAML and OIDC providers, so whoever can
      # rewrite a provider's metadata, thumbprints or audiences can sign in
      # as those roles. Providers have no path. Creating one stays open (EKS
      # IRSA needs it); roles that trust it are still bounded.
      Sid    = "DenyIdentityProviderChanges"
      Effect = "Deny"
      Action = [
        "iam:AddClientIDToOpenIDConnectProvider",
        "iam:DeleteOpenIDConnectProvider",
        "iam:DeleteSAMLProvider",
        "iam:RemoveClientIDFromOpenIDConnectProvider",
        "iam:UpdateOpenIDConnectProviderThumbprint",
        "iam:UpdateSAMLProvider",
      ]
      Resource = "*"
    },
    {
      Sid    = "DenyOrganizationAndAccountSettings"
      Effect = "Deny"
      Action = [
        "account:*",
        "iam:CreateAccountAlias",
        "iam:DeleteAccountAlias",
        "iam:DeleteAccountPasswordPolicy",
        "iam:SetSecurityTokenServicePreferences",
        "iam:UpdateAccountPasswordPolicy",
        "organizations:*",
      ]
      Resource = "*"
    },
  ]

  permissions_boundary_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = local.boundary_statements
  })
}
