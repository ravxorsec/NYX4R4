# ADR 0007 · Maintainers and access

20 December 2026 · NYXARA by Eftekhar Alam Pranto

[@ravxorsec](https://github.com/ravxorsec) and [@Pranto-Sec](https://github.com/Pranto-Sec) share project maintenance responsibility. GitHub permits [one owner for a personal repository](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/repository-access-and-collaboration/permission-levels-for-a-personal-account-repository). Keep the existing owner and history. Do not transfer the project, change account type or weaken branch protection to bypass that constraint.

## GitHub CLI evidence

Commands and returned values from the administrative session follow. The filters omit invitation IDs, URLs containing IDs and authentication details. A write invitation was sent once after the rejected request. Do not replay the mutation commands as status checks.

```console
$ gh api repos/ravxorsec/NYX4R4 --jq '[.owner.type,.owner.login,.permissions.admin,.default_branch]'
["User","ravxorsec",true,"main"]
$ gh api users/Pranto-Sec --jq '[.login,.type]'
["Pranto-Sec","User"]
$ gh api repos/ravxorsec/NYX4R4/collaborators/Pranto-Sec/permission --jq '[.permission,.role_name]'
["read","read"]
$ gh api repos/ravxorsec/NYX4R4/collaborators/Pranto-Sec -X PUT -f permission=admin --jq '[.invitee.login,.permissions]'
gh: Cannot assign Pranto-Sec permission of admin (Validation Failed)
{"message":"Validation Failed","errors":"Cannot assign Pranto-Sec permission of admin","documentation_url":"https://docs.github.com/rest/reference/repos#add-a-repository-collaborator","status":"422"}
$ gh api repos/ravxorsec/NYX4R4/collaborators/Pranto-Sec -X PUT -f permission=push --jq '[.invitee.login,.permissions]'
["Pranto-Sec","write"]
$ gh api repos/ravxorsec/NYX4R4/invitations --jq '.[]|select(.invitee.login=="Pranto-Sec")|[.invitee.login,.permissions]'
["Pranto-Sec","write"]
$ gh api repos/ravxorsec/NYX4R4/collaborators/Pranto-Sec/permission --jq '[.permission,.role_name]'
["read","read"]
$ gh api repos/ravxorsec/NYX4R4/collaborators/ravxorsec/permission --jq '[.permission,.role_name]'
["admin","admin"]
```

The invitation was pending at verification. No authenticated Pranto-Sec session was available. GitHub can ignore the CODEOWNERS entry for that account until write access is effective. Acceptance enables collaborator permissions subject to branch rules. It cannot confer parity for settings, secrets or branch administration. Equal administrative control would require a separate organization migration and verified assignments. No account credentials were shared.

GitHub validated the proposed joint review rule on the pull request as follows.

```console
$ gh api 'repos/ravxorsec/NYX4R4/codeowners/errors?ref=maintenance%2Fownership-install' --jq '.errors[]|[.kind,.message]'
["Unknown owner","Unknown owner on line 2: make sure @Pranto-Sec exists and has write access to the repository\n\n  * @ravxorsec @Pranto-Sec\n               ^"]
```

To preserve review routing, the file records both maintainers and keeps the proposed joint rule commented until the permission endpoint reports write access. Once accepted, activate that rule and check for zero validation errors.
