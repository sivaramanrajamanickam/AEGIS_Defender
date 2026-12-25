"""Leaked and guessable passwords. The leak service is played by a small stand-in; only made-up passwords are used."""
import hashlib

from aegis import passwords as P


def service(leaked: dict, asked: list):
    def get(url):
        asked.append(url)
        pre = url.rsplit("/", 1)[1]
        rows = ["0" * 35 + ":0"]                                     # a padding line
        for pw, n in leaked.items():
            h = hashlib.sha1(pw.encode()).hexdigest().upper()
            if h.startswith(pre):
                rows.append(f"{h[5:]}:{n}")
        return "\r\n".join(rows)
    return get


def test_leaked_password_is_found_and_never_sent():
    asked: list = []
    v, note = P.check([("mail", "Correct-Horse-9"), ("bank", "vT8#kLq92-unseen-phrase")], P.LeakCheck(service({"Correct-Horse-9": 4321}, asked)))
    assert not note and v[0].leaked == 4321 and v[0].bad and v[1].leaked == 0 and not v[1].bad
    assert all(len(u.rsplit("/", 1)[1]) == 5 for u in asked)            # five characters of the fingerprint, nothing else
    said = " ".join(x.line() for x in v) + " ".join(asked)
    assert "Correct-Horse-9" not in said and "vT8#kLq92" not in said and "4,321" in said


def test_padding_line_is_not_a_leak():
    h = P.fingerprint("x")
    assert P.parse_range(f"{h[5:]}:0", h[5:]) == 0


def test_offline_is_said_and_not_called_safe():
    def down(url):
        raise OSError("no network")
    v, note = P.check([("a", "vT8#kLq92-unseen-phrase")], P.LeakCheck(down))
    assert v[0].leaked is None and "NOT checked" in v[0].line() and "does not mean" in note


def test_guessable_habits():
    for pw in ("P@ssw0rd", "password2027", "Sekolah123", "qwertyui", "aaaaaaaa", "31122009", "Melaka2027!", "abc"):
        assert P.weak_reasons(pw), pw
    assert P.weak_reasons("Hockeyclub2027", ("hockeyclub",))
    for pw in ("vT8#kLq92-unseen-phrase", "purple river cabinet moon", "Zu7!qPd2mXw9"):
        assert not P.weak_reasons(pw, ("siti",)), pw


def test_reuse_and_file_formats():
    items = P.read_list("name,url,username,password\nShop,https://shop.example,ali,one-two-three\nMail,https://mail.example,ali,one-two-three\n")
    assert [i[0] for i in items] == ["Shop / ali", "Mail / ali"] and P.reused(items) == [["Shop / ali", "Mail / ali"]]
    assert P.read_list("ali:secret-one\nsecret two\n") == [("ali", "secret-one"), ("line 2", "secret two")]


def test_dump_lines():
    dump = "\n".join(f"user{i}@school.example:Rahsia{i}99" for i in range(8))
    assert P.dump_lines(dump) == (8, 0)
    assert P.dump_lines("\n".join(f"user{i}@school.example,$2b$12$abcdefghijklmnopqrstuv" for i in range(6))) == (6, 6)
    assert P.dump_lines("Contact: office@school.example\nali@school.example, Teacher\nsiti@school.example, 012-3456789\n")[0] == 0
