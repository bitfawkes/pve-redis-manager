"""CLI 'prm' — interfaccia a riga di comando con le stesse capacità dell'API."""
import argparse
import json
import os
import sys


def _out(obj):
    if isinstance(obj, str):
        print(obj)
    else:
        print(json.dumps(obj, indent=2, default=str))


def cmd_system(args):
    from . import caps as capslib
    _out(capslib.find_binaries())


def cmd_caps(args):
    from . import caps as capslib
    if args.refresh:
        try:
            report = None
            for path, info in capslib.find_binaries().items():
                try:
                    report = capslib.calibrate(path)
                    break
                except Exception as e:
                    print(f"calibrazione {path}: {e}", file=sys.stderr)
            if report:
                _out({"ok": True, "redis_version": report["redis_version"],
                      "directives": len(report["directives"])})
        except Exception as e:
            _out({"ok": False, "error": str(e)})
    else:
        _out(capslib.list_reports())


def cmd_firewall(args):
    from . import fwstatus
    try:
        ids = [int(x) for x in (args.vmids or "").split(",") if x.strip()]
        _out(fwstatus.status(ids) if ids else fwstatus.status())
    except Exception as e:
        _out({"error": str(e)})
        raise SystemExit(1)


def cmd_instance(args):
    from . import instances as I
    try:
        if args.action == "list":
            out = []
            for name, i in I.list_instances().items():
                s = I.status(name)
                out.append({**i, "status": s["active"], "live": s["info"]})
            _out(out)
        elif args.action == "connections":
            _out(I.connections(args.name))
        elif args.action == "acl-log":
            from . import acl as A
            _out(A.acl_log(args.name, args.lines))
        elif args.action == "persistence":
            from . import health as H
            from . import profiles as P
            _out({"conformance": P.check_profile_conformance(args.name),
                  "health": H.check(args.name)})
        elif args.action == "latency":
            _out(I.latency_histogram(args.name))
        elif args.action == "create":
            spec = {"name": args.name, "port": args.port, "bind": args.bind,
                    "guest_bind": args.guest_bind,
                    "apply_profile": args.profile,
                    "resources": {"memory_max": args.memory,
                                  "cpu_quota": args.cpu} if (args.memory or args.cpu) else None,
                    "description": args.description or ""}
            _out(I.create_instance({k: v for k, v in spec.items() if v is not None},
                                   start=not args.no_start))
        elif args.action == "delete":
            _out(I.delete_instance(args.name, keep_data=args.keep_data))
        elif args.action == "clone":
            _out(I.clone_instance(args.name, args.new_name, copy_data=args.copy_data))
        elif args.action in ("start", "stop", "restart", "enable", "disable"):
            _out(I.control(args.name, args.action))
        elif args.action == "auth-migrate":
            _out(I.ensure_instance_auth(args.name))
        elif args.action == "orphans":
            _out(I.find_orphans())
        elif args.action == "cleanup-orphan":
            pid = args.pid
            if pid is None and args.name:
                pid = int(args.name)
            if pid is None:
                _out({"error": "specificare il pid (--pid N o posizionale)"})
                return
            _out(I.cleanup_orphan(pid, confirm=args.confirm,
                                  remove_user=not args.keep_user))
        elif args.action == "status":
            _out(I.status(args.name))
        elif args.action == "logs":
            print(I.journal(args.name, args.lines))
        elif args.action == "show":
            _out(I.get_instance(args.name))
        else:
            print("azione non valida", file=sys.stderr)
    except Exception as e:
        _out({"error": str(e)})


def cmd_config(args):
    from . import change as C
    from . import instances as I
    from .redisconf import RedisConf
    try:
        if args.action == "show":
            inst = I.get_instance(args.instance)
            with open(inst["conf_path"]) as f:
                print(f.read())
        elif args.action == "set":
            inst = I.get_instance(args.instance)
            with open(inst["conf_path"]) as f:
                conf = RedisConf(text=f.read())
            for k, v in args.set:
                conf.set(k, v)
            ch = C.stage_config(args.instance, {"text": conf.text()},
                                actor=args.actor or "cli",
                                comment=args.comment or "")
            _out({"staged": ch["id"], "validation": ch["validation"],
                  "impact": ch["impact"]})
        elif args.action == "apply":
            _out(C.apply_change(args.change, allow_restart=args.allow_restart,
                                actor=args.actor or "cli"))
        elif args.action == "rollback":
            _out(C.rollback_change(args.change, actor=args.actor or "cli"))
        elif args.action == "list":
            _out(C.list_changes(args.instance))
        elif args.action == "validate":
            inst = I.get_instance(args.instance)
            with open(inst["conf_path"]) as f:
                text = f.read()
            from . import validate
            _out(validate.validate_conf(text, version=inst["version"],
                                        boot_test=args.boot_test,
                                        binary=inst["binary"]))
    except Exception as e:
        _out({"error": str(e)})


def cmd_user(args):
    from . import auth
    try:
        if args.action == "add":
            _out(auth.add_local_user(args.username, args.password, args.role))
        elif args.action == "delete":
            _out(auth.remove_local_user(args.username))
        elif args.action == "list":
            _out(auth.list_local_users())
        elif args.action == "password":
            auth.set_local_password(args.username, args.password)
            _out({"ok": True})
    except Exception as e:
        _out({"error": str(e)})


def cmd_workload(args):
    from . import workloads as W
    try:
        if args.action == "list":
            _out(W.list_workloads())
        elif args.action == "set":
            spec = {"instance": args.instance,
                    "keys": args.keys.split(",") if args.keys else [],
                    "channels": args.channels.split(",") if args.channels else [],
                    "commands": args.commands,
                    "perms": args.perms,
                    "password": args.password}
            _out(W.set_workload(args.vmid, spec))
        elif args.action == "unset":
            _out(W.unset_workload(args.vmid))
        elif args.action == "regen":
            _out(W.regenerate_workload_acls())
        elif args.action == "status":
            _out(W.workload_status(args.vmid))
        elif args.action == "revoke":
            _out(W.revoke_workload(args.vmid))
        elif args.action == "restore":
            _out(W.restore_workload(args.vmid))
        elif args.action == "rotate":
            _out(W.rotate_workload_password(args.vmid))
        elif args.action == "check":
            _out(W.check_connectivity(args.vmid, timeout=args.timeout))
    except Exception as e:
        _out({"error": str(e)})
        raise SystemExit(1)


def cmd_backup(args):
    from . import backup as B
    try:
        if args.action == "list":
            _out(B.list_backups(args.instance))
        elif args.action == "create":
            _out(B.create_backup(args.instance, mode=args.mode,
                                 comment=args.comment or ""))
        elif args.action == "run":
            _out(B.run_backup_once(args.instance, mode=args.mode,
                                   comment=args.comment or "timer"))
        elif args.action == "policy":
            if args.policy_action == "show":
                _out(B.get_backup_policy(args.instance))
            else:
                spec = {"enabled": args.policy_action == "enable"}
                if args.frequency:
                    spec["frequency"] = args.frequency
                if args.policy_mode:
                    spec["mode"] = args.policy_mode
                if args.keep is not None:
                    spec["keep"] = args.keep
                _out(B.set_backup_policy(args.instance, spec))
        elif args.action == "last":
            _out(B.read_last_backup())
        elif args.action == "verify":
            _out(B.verify_backup(args.instance, _bid(args)))
        elif args.action == "preview":
            _out(B.preview_restore(args.instance, _bid(args),
                                   target=args.target))
        elif args.action == "restore":
            _out(B.restore_backup(args.instance, _bid(args),
                                  target=args.target, confirm=args.confirm))
        elif args.action == "delete":
            _out(B.delete_backup(args.instance, _bid(args)))
        elif args.action == "repair":
            _out(B.repair_backup(args.instance, _bid(args),
                                 confirm=args.confirm))
    except Exception as e:
        _out({"error": str(e)})
        raise SystemExit(1)


def _bid(args):
    """Id backup: posizionale o opzione --backup."""
    bid = getattr(args, "backup", None) or getattr(args, "backup_id", None)
    if not bid:
        raise RuntimeError("specificare l'id del backup (posizionale o --backup)")
    return bid


def build_parser():
    p = argparse.ArgumentParser(prog="prm", description="pve-redis-manager")
    sub = p.add_subparsers(dest="cmd")

    sp = sub.add_parser("system")
    sp.set_defaults(fn=cmd_system)

    cp = sub.add_parser("caps")
    cp.add_argument("--refresh", action="store_true")
    cp.set_defaults(fn=cmd_caps)

    ip = sub.add_parser("instance")
    ip.add_argument("action", choices=["list", "create", "delete", "clone",
                                       "start", "stop", "restart", "enable",
                                       "disable", "status", "logs", "show",
                                       "auth-migrate", "orphans",
                                       "cleanup-orphan", "persistence",
                                       "latency", "connections", "acl-log"])
    ip.add_argument("name", nargs="?")
    ip.add_argument("--port", type=int)
    ip.add_argument("--bind")
    ip.add_argument("--guest-bind")
    ip.add_argument("--profile")
    ip.add_argument("--memory")
    ip.add_argument("--cpu", type=int)
    ip.add_argument("--description")
    ip.add_argument("--no-start", action="store_true")
    ip.add_argument("--keep-data", action="store_true")
    ip.add_argument("--copy-data", action="store_true")
    ip.add_argument("--new-name")
    ip.add_argument("--lines", type=int, default=200)
    ip.add_argument("--pid", type=int)
    ip.add_argument("--confirm", action="store_true")
    ip.add_argument("--keep-user", action="store_true")
    ip.set_defaults(fn=cmd_instance)

    cf = sub.add_parser("config")
    cf.add_argument("action", choices=["show", "set", "apply", "rollback",
                                       "list", "validate"])
    cf.add_argument("instance", nargs="?")
    cf.add_argument("--set", nargs=2, action="append", metavar=("KEY", "VALUE"))
    cf.add_argument("--change")
    cf.add_argument("--allow-restart", action="store_true")
    cf.add_argument("--comment")
    cf.add_argument("--actor")
    cf.add_argument("--boot-test", action="store_true")
    cf.set_defaults(fn=cmd_config)

    up = sub.add_parser("user")
    up.add_argument("action", choices=["add", "delete", "list", "password"])
    up.add_argument("username", nargs="?")
    up.add_argument("--password")
    up.add_argument("--role", default="admin")
    up.set_defaults(fn=cmd_user)

    wp = sub.add_parser("workload")
    wp.add_argument("action", choices=["list", "set", "unset", "regen",
                                       "status", "revoke", "restore",
                                       "rotate", "check"])
    wp.add_argument("vmid", nargs="?")
    wp.add_argument("--instance")
    wp.add_argument("--keys")
    wp.add_argument("--channels")
    wp.add_argument("--commands")
    wp.add_argument("--perms", choices=["rw", "ro", "pubsub", "custom"])
    wp.add_argument("--password")
    wp.add_argument("--timeout", type=int, default=4)
    wp.set_defaults(fn=cmd_workload)

    sp2 = sub.add_parser("serve")
    sp2.add_argument("--host", default="127.0.0.1")
    sp2.add_argument("--port", type=int, default=8383)
    sp2.set_defaults(fn=cmd_serve)

    bp = sub.add_parser("backup")
    bp.add_argument("action", choices=["list", "create", "run", "policy",
                                       "last", "verify", "preview", "restore",
                                       "delete", "repair"])
    bp.add_argument("instance", nargs="?")
    bp.add_argument("backup", nargs="?", help="id del backup (posizionale)")
    bp.add_argument("--backup", dest="backup_id")
    bp.add_argument("--mode", default="full", choices=["full", "rdb", "aof"])
    bp.add_argument("--comment")
    bp.add_argument("--target")
    bp.add_argument("--confirm", action="store_true")
    bp.add_argument("--policy-action", dest="policy_action",
                    choices=["show", "enable", "disable"])
    bp.add_argument("--frequency",
                    choices=["hourly", "daily", "weekly"])
    bp.add_argument("--policy-mode", dest="policy_mode",
                    choices=["full", "rdb", "aof"])
    bp.add_argument("--keep", type=int)
    bp.set_defaults(fn=cmd_backup)

    fp = sub.add_parser("firewall")
    fp.add_argument("action", choices=["status"])
    fp.add_argument("--vmids", help="es. 1300,1301: verifica regole per-guest")
    fp.set_defaults(fn=cmd_firewall)
    return p


def cmd_serve(args):
    import uvicorn
    uvicorn.run("prm.api:app", host=args.host, port=args.port, log_level="warning")


def main():
    parser = build_parser()
    args = parser.parse_args()
    if not getattr(args, "fn", None):
        parser.print_help()
        return 1
    args.fn(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
