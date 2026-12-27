//! Certificates shared by the TLS tests.
const std = @import("std");
const tls13 = @import("../quic/tls13.zig");

const CertEntry = tls13.CertEntry;

// Self-signed, valid to 2056. localhost and *.example.com share one P-256 key.
pub const test_ec_key_pem =
    \\-----BEGIN EC PRIVATE KEY-----
    \\MHcCAQEEIAKIla+65TNSSfs8RKsI9dq3KKp/WC0RUKceTUDNQYgPoAoGCCqGSM49
    \\AwEHoUQDQgAETSp/wPgU7+juILb0Ugk7IpUQd/TAcTd69dibi8gbAY23ktARkE9C
    \\53VIGla7Uzbu4gkotGeZg8ufOEbX4cC44w==
    \\-----END EC PRIVATE KEY-----
;
pub const test_localhost_pem =
    \\-----BEGIN CERTIFICATE-----
    \\MIIBlTCCATugAwIBAgIUJ0VVpBMXbR+m2qeJVtlLPwMGrS8wCgYIKoZIzj0EAwIw
    \\FDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MDkxODAyMjc1MVoYDzIwNTYwOTEw
    \\MDIyNzUxWjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjO
    \\PQMBBwNCAARNKn/A+BTv6O4gtvRSCTsilRB39MBxN3r12JuLyBsBjbeS0BGQT0Ln
    \\dUgaVrtTNu7iCSi0Z5mDy584RtfhwLjjo2kwZzAdBgNVHQ4EFgQUgsQXmkDpwyyD
    \\DE+urWAkJzlvp4gwHwYDVR0jBBgwFoAUgsQXmkDpwyyDDE+urWAkJzlvp4gwDwYD
    \\VR0TAQH/BAUwAwEB/zAUBgNVHREEDTALgglsb2NhbGhvc3QwCgYIKoZIzj0EAwID
    \\SAAwRQIhAL/ObOrd87Ioq197659prUHNDVOQ8y9LpqKlXroBCK0+AiBu5JczdLo0
    \\paz/2uMhZZ65w/QAplKh2+e0QSDAcZreyA==
    \\-----END CERTIFICATE-----
;
pub const test_wildcard_pem =
    \\-----BEGIN CERTIFICATE-----
    \\MIIBnDCCAUOgAwIBAgIUBeGIcIZGlWQDw9k8EVl0eQn+0i8wCgYIKoZIzj0EAwIw
    \\FjEUMBIGA1UEAwwLZXhhbXBsZS5jb20wIBcNMjYwOTE4MDIyNzUxWhgPMjA1NjA5
    \\MTAwMjI3NTFaMBYxFDASBgNVBAMMC2V4YW1wbGUuY29tMFkwEwYHKoZIzj0CAQYI
    \\KoZIzj0DAQcDQgAETSp/wPgU7+juILb0Ugk7IpUQd/TAcTd69dibi8gbAY23ktAR
    \\kE9C53VIGla7Uzbu4gkotGeZg8ufOEbX4cC446NtMGswHQYDVR0OBBYEFILEF5pA
    \\6cMsgwxPrq1gJCc5b6eIMB8GA1UdIwQYMBaAFILEF5pA6cMsgwxPrq1gJCc5b6eI
    \\MA8GA1UdEwEB/wQFMAMBAf8wGAYDVR0RBBEwD4INKi5leGFtcGxlLmNvbTAKBggq
    \\hkjOPQQDAgNHADBEAiBaUMdxsQOU9V2gfaL6EW0cblAScC1OvxJl+4P07YUxDAIg
    \\ffw63xlHzM5X1n+gB6U2k9pqnk+IQYwD2pyylUk/I74=
    \\-----END CERTIFICATE-----
;
pub const test_ed25519_key_pem =
    \\-----BEGIN PRIVATE KEY-----
    \\MC4CAQAwBQYDK2VwBCIEIC7QOG4KwXQFSsbxdpxWvVUO5ON7JPjpewzoDqKPZSoO
    \\-----END PRIVATE KEY-----
;
pub const test_ed25519_pem =
    \\-----BEGIN CERTIFICATE-----
    \\MIIBTzCCAQGgAwIBAgIUElLBZ3M+v85vUwlfAtwMIFA8fvQwBQYDK2VwMBIxEDAO
    \\BgNVBAMMB2VkLnRlc3QwIBcNMjYwOTE4MDIyNzUxWhgPMjA1NjA5MTAwMjI3NTFa
    \\MBIxEDAOBgNVBAMMB2VkLnRlc3QwKjAFBgMrZXADIQDDb3XnRnNGl7VnUxtvlAM3
    \\Wx++JEtaulpTtA6HsXZ5HaNnMGUwHQYDVR0OBBYEFLT9KJDLMqFxXjDiduG7N1zR
    \\HoZTMB8GA1UdIwQYMBaAFLT9KJDLMqFxXjDiduG7N1zRHoZTMA8GA1UdEwEB/wQF
    \\MAMBAf8wEgYDVR0RBAswCYIHZWQudGVzdDAFBgMrZXADQQCnjUP9Av1Ugtg6dE+7
    \\VljHsDK78pyjUZWFgeuzx/aQ2obYNKv3HLka/NYNWMQNiNeEFVpfwqDhBCAUe9ia
    \\angI
    \\-----END CERTIFICATE-----
;

/// interop/certs: a CA, and a leaf it signed for localhost, 127.0.0.1 and ::1
/// (valid to 2036).
pub const interop_ca_pem =
    \\-----BEGIN CERTIFICATE-----
    \\MIIBVTCB/KADAgECAgkAs84+0pSp5UkwCgYIKoZIzj0EAwIwHjEcMBoGA1UEAwwT
    \\cXVpYy16aWcgaW50ZXJvcCBDQTAeFw0yNjAzMTIwNDI1MDdaFw0zNjAzMDkwNDI1
    \\MDdaMB4xHDAaBgNVBAMME3F1aWMtemlnIGludGVyb3AgQ0EwWTATBgcqhkjOPQIB
    \\BggqhkjOPQMBBwNCAAS3jQ8iTpDTZ87j4sfrPztu4hr8d/Ep3m9Vt/+QmhVtVdrC
    \\uL+E7wLBHXKqkY7oBWt7WMjuTJHfsMzaQwNQvFm/oyMwITAPBgNVHRMBAf8EBTAD
    \\AQH/MA4GA1UdDwEB/wQEAwIBBjAKBggqhkjOPQQDAgNIADBFAiAbTTSRHrX8prIw
    \\4IJHkUCOEjBHCjflLVAlc3MnopJ/1AIhAIOQS3USGjl6TbHMGvRt2gZUNe+HXjq5
    \\64pxXZ9qM6nG
    \\-----END CERTIFICATE-----
;
pub const interop_server_pem =
    \\-----BEGIN CERTIFICATE-----
    \\MIIBgzCCASqgAwIBAgIJAMklErU+FL04MAoGCCqGSM49BAMCMB4xHDAaBgNVBAMM
    \\E3F1aWMtemlnIGludGVyb3AgQ0EwHhcNMjYwMzEyMTUzMzM1WhcNMzYwMzA5MTUz
    \\MzM1WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjOPQMB
    \\BwNCAARTMns09goeQ3p8Ws6i8oCqHHbbt+czZfUUMjWDVoO93AlWvUHu9HLTNQ7W
    \\BWRA8kZ6cncadFzlVtUZYeZHFG6fo1swWTA/BgNVHREEODA2gglsb2NhbGhvc3SC
    \\B3NlcnZlcjSCCHNlcnZlcjQ2hwR/AAABhxAAAAAAAAAAAAAAAAAAAAABMAkGA1Ud
    \\EwQCMAAwCwYDVR0PBAQDAgeAMAoGCCqGSM49BAMCA0cAMEQCIFKWL/UrEDzNdWCZ
    \\5us833b7ESITAHSb6bJFu6ZppJsGAiBgalDEBhK/fbDti9LZuhvEqIZlLBuFCYGJ
    \\jU0l+QUuXQ==
    \\-----END CERTIFICATE-----
;
pub const interop_server_key_pem =
    \\-----BEGIN EC PRIVATE KEY-----
    \\MHcCAQEEIDJQwRgYq5iuftGgBAqU8fTDw9HztFH2Ky3kR0N/wMLcoAoGCCqGSM49
    \\AwEHoUQDQgAEUzJ7NPYKHkN6fFrOovKAqhx227fnM2X1FDI1g1aDvdwJVr1B7vRy
    \\0zUO1gVkQPJGenJ3GnRc5VbVGWHmRxRunw==
    \\-----END EC PRIVATE KEY-----
;

// Self-signed RSA 2048 for rsa.test, valid to 2056; one key in both encodings.
pub const test_rsa_key_pem =
    \\-----BEGIN PRIVATE KEY-----
    \\MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCLluUTpduczsUW
    \\qxEOHAufcwrxDexevRw3afmCGxJVQrbW039Jye7RjlX4Ex3SXQlv6Irtpsd5bzdo
    \\A6zCFMotV2fLf38tkP/CDo+7uQzPCeVsi60a+MoDJDnhtIbw+WdL1gJ3Bu1ASK9N
    \\BYn2mtc2FX2GJPOpWwgzGdindm867UOfa8g1MTPwC1IRpjcqdydfbO+RzRMJYoCs
    \\Qvw01MjwdoCUdB7sJGZ/mEfeONSc/yzzei1c1rXCoUKj05rtEHNfiV43KIZJoVz2
    \\1fZQk8D3n/3/UOlMPHmp5e3lFnSwfsKaIKuYE6pBa031Y1k3N/UHAKJ7Fj3p9+4o
    \\4RKGWdl/AgMBAAECggEAGL7dSUhj0D6Pjd8xnNC39sJMNEOFnZ3kvKYax0fJTjgP
    \\dbH0pL4ZiiizcNDivoIjxCTzTAH+5rYimlvcamOJG9Sc3+RwRUGpNVuje2HotWNJ
    \\up5gR6HHHhtz72EzctCj0TvVIAioUncQLJVIyeDVOg9BO2CdmW472+M/FyDVwxo9
    \\jq9DKXbQUd7h+fuBlBG3UcC+Nq7psUJfSjpzAmH9GU/58fPgHtioq1js3o2iEHN5
    \\wVx7VE01nbkG1pPV/Pl0EYA5Bty30+x5mp5F7CQP0yJKykoq12JYXOqSVFNsYQ4u
    \\AhILGmtHSN60kSfiArLCS6poG+d/hIPryLKY/zHRYQKBgQDC4MJmhQYN4Mwfi0do
    \\F8jqfVSoYAZvt7DtzfkE8NFC3K59x2/U4bOxF3D6i+3s4ZssQuG+8WrSaRawijRV
    \\xnomZhkZuwnTelYOUgw5wEaYQ39G6Qg9gnJH4Q5+b5hAcHRVarzXP2SOonSyGxN6
    \\wU4Crtsb1DnwaEotAl3m5v8ihwKBgQC3XuFluf8gwZHgDTwMNPAt6UbcQBLeuJg4
    \\u5yoOwuwIpChwuJ8fAjNpRxS7gX3gc1HwWy+QaGy5ZSEn59vFksu5d2BGcMmnEFF
    \\DngyLRnoKNJF51Ql9XsNF0PGY24PIg+luIiDd/cJMlUEpzm4anBWPZnrKubN1jdr
    \\0XMixOI3SQKBgDnZvPvwG1b9V7s5fm4hOWya3gnJz79UWXqOvZDA6G4f0tDV5pXc
    \\lppIqipGZc//PTBLfnZPdnWV6r1nmZeo/tPtVSA1TPpxg6BmrOhr8sj6qIrlXKPd
    \\2I0L+2B/QkRG3dIJiJuhXvmUsm246fRz8/OJ8tN1EeoTG4n2/OcxxaV7AoGBAJtp
    \\zg1C0+n2RWWoseECqSGwWf9oStX7jABhekfXK3PQB9ch7oVlNqzcqKHc3K/Gkq6j
    \\UD/8LkkKbZLuGtmzAmuwJMk7hXve6S7XMaYNNazflD/s7RPy96TDuAyXzvsCelKR
    \\kRoj/fsMbqQv+yrDA40ETsTTKqUATx6ReUzZo4UJAoGATbmjzfHw8t8AI8gYk1oy
    \\J3ct6TvTgtVsxyI6V1Yt+LfHbYQGP/GQu934hVmKD/k9YTl3o/P8YhWetM2uZKj2
    \\nqZoZHlMtBeOFR3g971pKHpLjivELoUn2V4GhThuoOwx5vgQjfwOz9A/YzOu4dfi
    \\O7/RxOnTzgGPD6q2hDukKUg=
    \\-----END PRIVATE KEY-----
;
pub const test_rsa_key_pkcs1_pem =
    \\-----BEGIN RSA PRIVATE KEY-----
    \\MIIEowIBAAKCAQEAi5blE6XbnM7FFqsRDhwLn3MK8Q3sXr0cN2n5ghsSVUK21tN/
    \\Scnu0Y5V+BMd0l0Jb+iK7abHeW83aAOswhTKLVdny39/LZD/wg6Pu7kMzwnlbIut
    \\GvjKAyQ54bSG8PlnS9YCdwbtQEivTQWJ9prXNhV9hiTzqVsIMxnYp3ZvOu1Dn2vI
    \\NTEz8AtSEaY3KncnX2zvkc0TCWKArEL8NNTI8HaAlHQe7CRmf5hH3jjUnP8s83ot
    \\XNa1wqFCo9Oa7RBzX4leNyiGSaFc9tX2UJPA95/9/1DpTDx5qeXt5RZ0sH7CmiCr
    \\mBOqQWtN9WNZNzf1BwCiexY96ffuKOEShlnZfwIDAQABAoIBABi+3UlIY9A+j43f
    \\MZzQt/bCTDRDhZ2d5LymGsdHyU44D3Wx9KS+GYoos3DQ4r6CI8Qk80wB/ua2Ippb
    \\3GpjiRvUnN/kcEVBqTVbo3th6LVjSbqeYEehxx4bc+9hM3LQo9E71SAIqFJ3ECyV
    \\SMng1ToPQTtgnZluO9vjPxcg1cMaPY6vQyl20FHe4fn7gZQRt1HAvjau6bFCX0o6
    \\cwJh/RlP+fHz4B7YqKtY7N6NohBzecFce1RNNZ25BtaT1fz5dBGAOQbct9PseZqe
    \\RewkD9MiSspKKtdiWFzqklRTbGEOLgISCxprR0jetJEn4gKywkuqaBvnf4SD68iy
    \\mP8x0WECgYEAwuDCZoUGDeDMH4tHaBfI6n1UqGAGb7ew7c35BPDRQtyufcdv1OGz
    \\sRdw+ovt7OGbLELhvvFq0mkWsIo0VcZ6JmYZGbsJ03pWDlIMOcBGmEN/RukIPYJy
    \\R+EOfm+YQHB0VWq81z9kjqJ0shsTesFOAq7bG9Q58GhKLQJd5ub/IocCgYEAt17h
    \\Zbn/IMGR4A08DDTwLelG3EAS3riYOLucqDsLsCKQocLifHwIzaUcUu4F94HNR8Fs
    \\vkGhsuWUhJ+fbxZLLuXdgRnDJpxBRQ54Mi0Z6CjSRedUJfV7DRdDxmNuDyIPpbiI
    \\g3f3CTJVBKc5uGpwVj2Z6yrmzdY3a9FzIsTiN0kCgYA52bz78BtW/Ve7OX5uITls
    \\mt4Jyc+/VFl6jr2QwOhuH9LQ1eaV3JaaSKoqRmXP/z0wS352T3Z1leq9Z5mXqP7T
    \\7VUgNUz6cYOgZqzoa/LI+qiK5Vyj3diNC/tgf0JERt3SCYiboV75lLJtuOn0c/Pz
    \\ifLTdRHqExuJ9vznMcWlewKBgQCbac4NQtPp9kVlqLHhAqkhsFn/aErV+4wAYXpH
    \\1ytz0AfXIe6FZTas3Kih3NyvxpKuo1A//C5JCm2S7hrZswJrsCTJO4V73uku1zGm
    \\DTWs35Q/7O0T8vekw7gMl877AnpSkZEaI/37DG6kL/sqwwONBE7E0yqlAE8ekXlM
    \\2aOFCQKBgE25o83x8PLfACPIGJNaMid3Lek704LVbMciOldWLfi3x22EBj/xkLvd
    \\+IVZig/5PWE5d6Pz/GIVnrTNrmSo9p6maGR5TLQXjhUd4Pe9aSh6S44rxC6FJ9le
    \\BoU4bqDsMeb4EI38Ds/QP2MzruHX4ju/0cTp084Bjw+qtoQ7pClI
    \\-----END RSA PRIVATE KEY-----
;
pub const test_rsa_pem =
    \\-----BEGIN CERTIFICATE-----
    \\MIIDHjCCAgagAwIBAgIUUGw1tStpk7PuXgITczXn9WCmMYMwDQYJKoZIhvcNAQEL
    \\BQAwEzERMA8GA1UEAwwIcnNhLnRlc3QwIBcNMjYwOTE4MjMxMDEzWhgPMjA1NjA5
    \\MTAyMzEwMTNaMBMxETAPBgNVBAMMCHJzYS50ZXN0MIIBIjANBgkqhkiG9w0BAQEF
    \\AAOCAQ8AMIIBCgKCAQEAi5blE6XbnM7FFqsRDhwLn3MK8Q3sXr0cN2n5ghsSVUK2
    \\1tN/Scnu0Y5V+BMd0l0Jb+iK7abHeW83aAOswhTKLVdny39/LZD/wg6Pu7kMzwnl
    \\bIutGvjKAyQ54bSG8PlnS9YCdwbtQEivTQWJ9prXNhV9hiTzqVsIMxnYp3ZvOu1D
    \\n2vINTEz8AtSEaY3KncnX2zvkc0TCWKArEL8NNTI8HaAlHQe7CRmf5hH3jjUnP8s
    \\83otXNa1wqFCo9Oa7RBzX4leNyiGSaFc9tX2UJPA95/9/1DpTDx5qeXt5RZ0sH7C
    \\miCrmBOqQWtN9WNZNzf1BwCiexY96ffuKOEShlnZfwIDAQABo2gwZjAdBgNVHQ4E
    \\FgQUk5aWIT9A0Vwn1zm9PSQDHymGn0YwHwYDVR0jBBgwFoAUk5aWIT9A0Vwn1zm9
    \\PSQDHymGn0YwDwYDVR0TAQH/BAUwAwEB/zATBgNVHREEDDAKgghyc2EudGVzdDAN
    \\BgkqhkiG9w0BAQsFAAOCAQEAIKPceZej+AG5DmqR6iolJqGmHmSackCfrnAn9+aO
    \\tsUuUxbt1ysZhlRjXmIyrOn3JgsLQ2/f25uY1J4M1N3ym0T++jf4l2I+VVXiaMju
    \\2OozAZ7hidrSiJKbj8zn1iZEuBqbO0gNrqYjGD7FZ6DSQ7kF8ybVm3LdsvC+jOfu
    \\MKBzanEj3FrYCLZ5RCZM9BX6zv46V0ZKy73zFygxuO6imSBaWzDu13z0h/3Zs41E
    \\3cEMghT7DuKeXjdMf305maATFQXwHCBzCuILoyw23zGvwC9sWRFLTxp1vmE27dvB
    \\KJo55A5fPAirdh6Fhbp9m9QOGfDOmksPhLjIBrG+Kj3wEQ==
    \\-----END CERTIFICATE-----
;
/// Checked with openssl; see "a PSS signature matches one OpenSSL verified" in quic/rsa.zig.
pub const test_rsa_pss_fixture_hex =
    "0ab1f504ca9b6fa0786a9695a3166e0d1fc327e6faa2b9e1783dc38ef1c4ddf2" ++
    "ff7c023f44a2652bf79487d497a9928d96039643c99e05036e64cafce95b7a0e" ++
    "8f98ab5c82ea9cced5a3a60534054444d9463d0019a1dba0bf37571e9cc2f021" ++
    "a0b6d1ebef898b31b98d998393989a7bd35fcb6515a8f3a7b6cf79e3836df06d" ++
    "500ca2f5651993cb557fbe6da15251dbc8dfd51c3634c8cdcb18ad6b32edfa1d" ++
    "7954e2824def11094b3da8139daa08daa01c8062c9205d766b4e284dba30231e" ++
    "a1d18d9f4fadb58e7d0a2e3073eba52ad548e49a1875f94f24279ac4e7bd213b" ++
    "3f882c2c0bee88be1e08b489adc6d1f5df504bcd8c06890eecfca53b6c3398fb";

pub const TestCerts = struct {
    der: [3][1024]u8,
    chains: [3][1][]const u8,
    key_der: [2][256]u8,
    entries: [3]CertEntry,

    /// Entry 0 (default) is localhost, 1 is *.example.com, 2 is Ed25519 ed.test.
    pub fn load(self: *TestCerts) !void {
        const pems = [3][]const u8{ test_localhost_pem, test_wildcard_pem, test_ed25519_pem };
        for (pems, 0..) |pem, i| self.chains[i] = .{try tls13.parsePemCert(pem, &self.der[i])};
        const ec = try tls13.extractEcPrivateKey(try tls13.parsePemPrivateKey(test_ec_key_pem, &self.key_der[0]));
        const ed = try tls13.extractEd25519PrivateKey(try tls13.parsePemPrivateKey(test_ed25519_key_pem, &self.key_der[1]));
        self.entries = .{
            .{ .server_names = &.{"localhost"}, .cert = .{ .cert_chain_der = &self.chains[0], .private_key_bytes = ec } },
            .{ .server_names = &.{"*.example.com"}, .cert = .{ .cert_chain_der = &self.chains[1], .private_key_bytes = ec } },
            .{ .server_names = &.{"ed.test"}, .cert = .{
                .cert_chain_der = &self.chains[2],
                .private_key_bytes = ed,
                .private_key_algorithm = .ed25519,
            } },
        };
    }
};

/// rsa.test's certificate with its key, read from either encoding.
pub const RsaCert = struct {
    der: [1536]u8,
    chain: [1][]const u8,
    key_der: [2048]u8,
    cert: tls13.ServerCertificate,

    pub fn load(self: *RsaCert, pkcs1: bool) !void {
        self.chain = .{try tls13.parsePemCert(test_rsa_pem, &self.der)};
        const pem = if (pkcs1) test_rsa_key_pkcs1_pem else test_rsa_key_pem;
        const key = try tls13.extractPrivateKey(try tls13.parsePemPrivateKey(pem, &self.key_der));
        self.cert = .{ .cert_chain_der = &self.chain, .private_key_bytes = key.bytes, .private_key_algorithm = key.algorithm };
    }
};

// Client certificates. `client_ca_pem` issued `client_pem` (CN=alice,
// O=Example, clientAuth), the expired one, and `client_server_only_pem`
// (serverAuth only); `client_foreign_pem` comes from another CA. All but
// the RSA one share `client_key_pem`. Valid to 2056 unless stated.
pub const client_ca_pem =
    \\-----BEGIN CERTIFICATE-----
    \\MIIBqzCCAVGgAwIBAgIUGIMU2On6/j1ozZDG+zaQs9GdtPcwCgYIKoZIzj0EAwIw
    \\IjEgMB4GA1UEAwwXcXVpYy16aWcgdGVzdCBjbGllbnQgQ0EwIBcNMjYwMTAxMDAw
    \\MDAwWhgPMjA1NjAxMDEwMDAwMDBaMCIxIDAeBgNVBAMMF3F1aWMtemlnIHRlc3Qg
    \\Y2xpZW50IENBMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEhGptHXw+7rsceme+
    \\r7LaBGFfwCyz1SfCpxBlBSdNr98SBVJdsUjm2sqzXKMrowiN4dgsFm/8zpelwzyb
    \\c/YUnqNjMGEwHQYDVR0OBBYEFLJiJCzGNTHs0Y02bnX71lvBjpXJMB8GA1UdIwQY
    \\MBaAFLJiJCzGNTHs0Y02bnX71lvBjpXJMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0P
    \\AQH/BAQDAgEGMAoGCCqGSM49BAMCA0gAMEUCIQDWK+jOEXoAtxkP5gCJkO/CTXid
    \\IuXp95arL+XBIcbt5QIgEtgmYno7eWStzprUDDbaZAJIIK9AiOKAgchhXW9gaoo=
    \\-----END CERTIFICATE-----
;
pub const client_key_pem =
    \\-----BEGIN EC PRIVATE KEY-----
    \\MHcCAQEEIMYqDe+qGWUMWr2cP0jGhUBaLx60kMxRk6kHuJgGRasLoAoGCCqGSM49
    \\AwEHoUQDQgAEggJQsx8u4b5CpcBR17RVq1Mm1kMUle0ta8mfHRskWQ10HA3RfOw4
    \\o107ubormjckR45Rmjm4Xq1WE9RneZlnCQ==
    \\-----END EC PRIVATE KEY-----
;
pub const client_pem =
    \\-----BEGIN CERTIFICATE-----
    \\MIIBpzCCAU6gAwIBAgICEAEwCgYIKoZIzj0EAwIwIjEgMB4GA1UEAwwXcXVpYy16
    \\aWcgdGVzdCBjbGllbnQgQ0EwIBcNMjYwMTAxMDAwMDAwWhgPMjA1NjAxMDEwMDAw
    \\MDBaMCIxDjAMBgNVBAMMBWFsaWNlMRAwDgYDVQQKDAdFeGFtcGxlMFkwEwYHKoZI
    \\zj0CAQYIKoZIzj0DAQcDQgAEggJQsx8u4b5CpcBR17RVq1Mm1kMUle0ta8mfHRsk
    \\WQ10HA3RfOw4o107ubormjckR45Rmjm4Xq1WE9RneZlnCaNyMHAwCQYDVR0TBAIw
    \\ADAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwIwHQYDVR0OBBYE
    \\FIr+M6VRCTrBKuMsho27+ubFDIUjMB8GA1UdIwQYMBaAFLJiJCzGNTHs0Y02bnX7
    \\1lvBjpXJMAoGCCqGSM49BAMCA0cAMEQCICE7NVcMYlLEQg9BlS2uQlV4rx2qH7LY
    \\KObYU/veOQmkAiAbs5FLeyrqSfGOm08XkPjd0gZRf9QD1KzMj08FWOy5wA==
    \\-----END CERTIFICATE-----
;
/// Valid in 2020 only.
pub const client_expired_pem =
    \\-----BEGIN CERTIFICATE-----
    \\MIIBpzCCAUygAwIBAgICEAIwCgYIKoZIzj0EAwIwIjEgMB4GA1UEAwwXcXVpYy16
    \\aWcgdGVzdCBjbGllbnQgQ0EwHhcNMjAwMTAxMDAwMDAwWhcNMjEwMTAxMDAwMDAw
    \\WjAiMQ4wDAYDVQQDDAVhbGljZTEQMA4GA1UECgwHRXhhbXBsZTBZMBMGByqGSM49
    \\AgEGCCqGSM49AwEHA0IABIICULMfLuG+QqXAUde0VatTJtZDFJXtLWvJnx0bJFkN
    \\dBwN0XzsOKNdO7m6K5o3JEeOUZo5uF6tVhPUZ3mZZwmjcjBwMAkGA1UdEwQCMAAw
    \\DgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMCMB0GA1UdDgQWBBSK
    \\/jOlUQk6wSrjLIaNu/rmxQyFIzAfBgNVHSMEGDAWgBSyYiQsxjUx7NGNNm51+9Zb
    \\wY6VyTAKBggqhkjOPQQDAgNJADBGAiEA+A+fLUcNqCK3nDRiEOxmi92CQcd1rW+H
    \\wNryF59SOwsCIQC3t0t8HYqS/+B9q6t27RoeBtbpRNBwHAnnuDYUw7WkiQ==
    \\-----END CERTIFICATE-----
;
pub const client_foreign_pem =
    \\-----BEGIN CERTIFICATE-----
    \\MIIBoTCCAUigAwIBAgICEAMwCgYIKoZIzj0EAwIwHDEaMBgGA1UEAwwRcXVpYy16
    \\aWcgb3RoZXIgQ0EwIBcNMjYwMTAxMDAwMDAwWhgPMjA1NjAxMDEwMDAwMDBaMCIx
    \\DjAMBgNVBAMMBWFsaWNlMRAwDgYDVQQKDAdFeGFtcGxlMFkwEwYHKoZIzj0CAQYI
    \\KoZIzj0DAQcDQgAEggJQsx8u4b5CpcBR17RVq1Mm1kMUle0ta8mfHRskWQ10HA3R
    \\fOw4o107ubormjckR45Rmjm4Xq1WE9RneZlnCaNyMHAwCQYDVR0TBAIwADAOBgNV
    \\HQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwIwHQYDVR0OBBYEFIr+M6VR
    \\CTrBKuMsho27+ubFDIUjMB8GA1UdIwQYMBaAFJOcW1e0rRsO05a8zARBYJFTUNw0
    \\MAoGCCqGSM49BAMCA0cAMEQCIFPo+yac+H2WgGWDJOj+BPaIAsVhFMEhE2W/rAaw
    \\bSEbAiAC/iTech3SV+pBMjVfha2sTfOJUA2zawnsEH8/EzGGJw==
    \\-----END CERTIFICATE-----
;
pub const client_server_only_pem =
    \\-----BEGIN CERTIFICATE-----
    \\MIIBpzCCAU6gAwIBAgICEAQwCgYIKoZIzj0EAwIwIjEgMB4GA1UEAwwXcXVpYy16
    \\aWcgdGVzdCBjbGllbnQgQ0EwIBcNMjYwMTAxMDAwMDAwWhgPMjA1NjAxMDEwMDAw
    \\MDBaMCIxDjAMBgNVBAMMBWFsaWNlMRAwDgYDVQQKDAdFeGFtcGxlMFkwEwYHKoZI
    \\zj0CAQYIKoZIzj0DAQcDQgAEggJQsx8u4b5CpcBR17RVq1Mm1kMUle0ta8mfHRsk
    \\WQ10HA3RfOw4o107ubormjckR45Rmjm4Xq1WE9RneZlnCaNyMHAwCQYDVR0TBAIw
    \\ADAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEwHQYDVR0OBBYE
    \\FIr+M6VRCTrBKuMsho27+ubFDIUjMB8GA1UdIwQYMBaAFLJiJCzGNTHs0Y02bnX7
    \\1lvBjpXJMAoGCCqGSM49BAMCA0cAMEQCIHl8VyEvnOpgzKkNkDLB5iG0mf0dPjqJ
    \\mfOck2OTv4F/AiB98fyhaG9gTxTAuy8Os3poEHjwnucL3GgwWwsWX+SG5A==
    \\-----END CERTIFICATE-----
;
/// PKCS#1 RSA-2048 key of `client_rsa_pem` (CN=bob).
pub const client_rsa_key_pem =
    \\-----BEGIN RSA PRIVATE KEY-----
    \\MIIEowIBAAKCAQEA0vD8oPqn0z0YP3rgnetrwYPYuW9OLanPh/iFaYT+ivZEcNFd
    \\PmGzoLm/gqku9hOWgFTVSkJYFA40GJAEWSyaCXiijWxz5axqCdiX4IWJ7j9OKq6V
    \\CO+qG7YWY+55VuVBismaPwrBtpgJh5xMvjNUu04XJjcwkoJpEmoeBnMBDcH9wTZV
    \\/gR2VAwvxC2KCJMxrm3rT/LQdIxcNbsmx2ohmtaet33hY8b4E6oRm58ZqppHvQVC
    \\wzKVmpOGHAbJ699DSkJBP+XHAKd5mM1z2IU0j/EofI74hbXdFcxFhifnvFwPrF/f
    \\sVm4L7oeZML3gOhHdCBzPTwZILXlmg16xryQKwIDAQABAoIBAADI2O9ZNoE4uu+e
    \\YHeyprUfta0nhn47ZEChztsE5/JFjnJdJemXcQfPjp3oarCD7yZlgZEd7+ElMAfs
    \\ZmvqBebZHcxxS2MlOgzIVvEzFdXMPzQqgkR4FPKoMP7HsSuGIkW1KnQfOY4P8RuR
    \\GkGI0RvvFz82QagQkaS5F9M8JESHPthjjcnNhy/Jl9S/XbzRN6Y/EZ+bKzxm6CA5
    \\R//1712Fg18+72KN2aChCjfw/BAo7FPfGuxIbyI8BS+UMUhgguLlCHFFJovSLAS0
    \\Mk/s4CL1gVaMZlyeMLdh6hkb14Iz5c6j1NUl6zs2zF8CNuUPnWKQnFnLGuR6HOcR
    \\sNaeOkkCgYEA7LWaLEBPrYfOyQ0c645UO4HGz0fVit9xy8Bu5L7vpAi+S/KWVlMz
    \\YzSxaIsAuHzkoDi/sv7uvP+mTASkT7/8753JZh2wQyBUqPyp2j8XTFzEAUJluIxK
    \\JUNnxCrYuvp3Ni6nhihYxRd8dmB6vBhXM3sSnKphCEs8i5gUUrdl648CgYEA5CHL
    \\OPuoY+6318iLYi15NXpkfMg42bipf0YU0ST+pVm1Hms8PUovJWhS5cz6EMRhWfgH
    \\U37Nao5j7z6+hrlhcve7mHes7uivxSRadFE0+hNYX3kOGUtqCvNKy3kk+TQBHpuN
    \\V2z/4aI7kLfpsKejvgO2jxU7HqrN4qrhV3fd86UCgYA5n5Pihd1frxnl061goota
    \\2SLevuv7HJ4FLdlREjIgSoiY0HtMlICD/AXcH0qTnsPBRU9Vcb4IgGupQdAGIgSf
    \\CFhI5Z1NGgfCA5ANsyIm0sZcUB+XJ3+9RoVyOcP88JAovn7Fp/jEMg14e9AlDf/c
    \\Zm+Hd+qbLEWW7fS0ljTXfQKBgCoNtLmnYm4xhkBH3rHVch+SlU2PVzODX/NvRs0b
    \\BboTZFjcKbmeoDxEE+v6sio/GTcNisQwfstivjdPGK4bJESeOD2t6foMeMJdpjME
    \\+UAUKtlGpnuxNDYajTIe/drWZFJxGEgCdtTwJAzUaka/UGbpplCP+Fr534QmPe3y
    \\0b5lAoGBAIei8HF9Mxv7cNwTNYOWCw3RYSzlzyG+/yXfGNGJX6tKbGdw0qeW7YYV
    \\TfBzindaZem1NRcws7eAA9EJ7oyDmXcQTrETDFdruRu8wUNeJ+UCpC1nK3OVzM36
    \\aJobl7xaCow4hGAPaoeklBTf4miFS+4PV+PIObnAerG/mB1F26NC
    \\-----END RSA PRIVATE KEY-----
;
pub const client_rsa_pem =
    \\-----BEGIN CERTIFICATE-----
    \\MIICXzCCAgWgAwIBAgICEAUwCgYIKoZIzj0EAwIwIjEgMB4GA1UEAwwXcXVpYy16
    \\aWcgdGVzdCBjbGllbnQgQ0EwIBcNMjYwMTAxMDAwMDAwWhgPMjA1NjAxMDEwMDAw
    \\MDBaMA4xDDAKBgNVBAMMA2JvYjCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoC
    \\ggEBANLw/KD6p9M9GD964J3ra8GD2LlvTi2pz4f4hWmE/or2RHDRXT5hs6C5v4Kp
    \\LvYTloBU1UpCWBQONBiQBFksmgl4oo1sc+WsagnYl+CFie4/TiqulQjvqhu2FmPu
    \\eVblQYrJmj8KwbaYCYecTL4zVLtOFyY3MJKCaRJqHgZzAQ3B/cE2Vf4EdlQML8Qt
    \\igiTMa5t60/y0HSMXDW7JsdqIZrWnrd94WPG+BOqEZufGaqaR70FQsMylZqThhwG
    \\yevfQ0pCQT/lxwCneZjNc9iFNI/xKHyO+IW13RXMRYYn57xcD6xf37FZuC+6HmTC
    \\94DoR3Qgcz08GSC15ZoNesa8kCsCAwEAAaNyMHAwCQYDVR0TBAIwADAOBgNVHQ8B
    \\Af8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwIwHQYDVR0OBBYEFK4SefAY3lko
    \\B66Um8Lv9RWeVPt2MB8GA1UdIwQYMBaAFLJiJCzGNTHs0Y02bnX71lvBjpXJMAoG
    \\CCqGSM49BAMCA0gAMEUCIEpukPhPP5da8qXhqhhrgVuXOaQoPdoXAX0oYhlTTqUr
    \\AiEAso7ive8iCR7GXnxuVXaILDymZzP7wpvi4NmR/LCg27A=
    \\-----END CERTIFICATE-----
;

/// The client certificates above, parsed, and a bundle trusting
/// `client_ca_pem`. Keep it in place once loaded: certificates point into it.
pub const ClientCerts = struct {
    bundle: std.crypto.Certificate.Bundle,
    der: [6][2048]u8,
    chains: [6][1][]const u8,
    key_der: [2][2048]u8,
    ec_key: []const u8,
    rsa_key: []const u8,

    pub const Which = enum { valid, expired, foreign, server_only, rsa };

    pub fn load(self: *ClientCerts, gpa: std.mem.Allocator) !void {
        self.bundle = .empty;
        errdefer self.bundle.deinit(gpa);
        const ca = try tls13.parsePemCert(client_ca_pem, &self.der[5]);
        try self.bundle.bytes.appendSlice(gpa, ca);
        try self.bundle.parseCert(gpa, 0, @import("../sys.zig").realtimeSeconds());
        const pems = [5][]const u8{ client_pem, client_expired_pem, client_foreign_pem, client_server_only_pem, client_rsa_pem };
        for (pems, 0..) |pem, i| self.chains[i] = .{try tls13.parsePemCert(pem, &self.der[i])};
        self.ec_key = (try tls13.extractPrivateKey(try tls13.parsePemPrivateKey(client_key_pem, &self.key_der[0]))).bytes;
        self.rsa_key = (try tls13.extractPrivateKey(try tls13.parsePemPrivateKey(client_rsa_key_pem, &self.key_der[1]))).bytes;
    }

    pub fn deinit(self: *ClientCerts, gpa: std.mem.Allocator) void {
        self.bundle.deinit(gpa);
    }

    pub fn certificate(self: *const ClientCerts, which: Which) tls13.ServerCertificate {
        const i = @backingInt(which);
        if (which == .rsa) return .{ .cert_chain_der = &self.chains[i], .private_key_bytes = self.rsa_key, .private_key_algorithm = .rsa };
        return .{ .cert_chain_der = &self.chains[i], .private_key_bytes = self.ec_key };
    }
};

// What no public CA signs with any more, made by `openssl x509 -new`, valid to
// 2056. `rsa_leaf_pem` (SHA-256) and `sha1_leaf_pem` are signed with
// `test_rsa_pem`'s key; `sha1_root_pem` is that CA again, its self-signature
// SHA-1. `rsa1024_ca_pem` has a 1024-bit key and signed `rsa1024_leaf_pem`.
pub const rsa_leaf_pem =
    \\-----BEGIN CERTIFICATE-----
    \\MIICFTCB/qADAgECAgEBMA0GCSqGSIb3DQEBCwUAMBMxETAPBgNVBAMMCHJzYS50
    \\ZXN0MCAXDTIwMDEwMTAwMDAwMFoYDzIwNTYwMTAxMDAwMDAwWjAPMQ0wCwYDVQQD
    \\DARsZWFmMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEpgx27yndiWKCBXl2r9nm
    \\oO0TMObhcvTOrUyNOyXdZPfWlwwvNYj4IjNGFQxZfn6+HNXUEi6891cONgBV/7Gz
    \\LaNCMEAwHQYDVR0OBBYEFN54SGNIcER7iDiRpBiXkQQlLEAMMB8GA1UdIwQYMBaA
    \\FJOWliE/QNFcJ9c5vT0kAx8php9GMA0GCSqGSIb3DQEBCwUAA4IBAQBEDdT02rY+
    \\nbanI/JPGWdE9a0zfVcIx6qsISbbkfZy7SIn929Oh/MRJuM/K7m+pm/aBsKBuBh3
    \\ZkVdNCbF6veVNZ0gjoMfC9c2vVvrW+Olk9AhrJK3A37MBcgPT0w3wlsahzrAHIfD
    \\8PJJHcUu2kCKb3Qh0uLBisWybC8VontRsam3fr6qqTFqCNSSd90TSD4UDDjqY2D0
    \\etqknaow4Nq+3JzoH5JZu8lBAbORRbGdI6hq0MYGK3ja/VOGzVq7XS85cBE4i4W9
    \\16Xus0E/ngCy7Fi37XKF6sroO0qeG+ONsX7sEaku0YbElfuXXou0oLiE61t5WzM1
    \\A4HNlJU4A7K9
    \\-----END CERTIFICATE-----
;
pub const sha1_leaf_pem =
    \\-----BEGIN CERTIFICATE-----
    \\MIICFTCB/qADAgECAgEBMA0GCSqGSIb3DQEBBQUAMBMxETAPBgNVBAMMCHJzYS50
    \\ZXN0MCAXDTIwMDEwMTAwMDAwMFoYDzIwNTYwMTAxMDAwMDAwWjAPMQ0wCwYDVQQD
    \\DARsZWFmMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEpgx27yndiWKCBXl2r9nm
    \\oO0TMObhcvTOrUyNOyXdZPfWlwwvNYj4IjNGFQxZfn6+HNXUEi6891cONgBV/7Gz
    \\LaNCMEAwHQYDVR0OBBYEFN54SGNIcER7iDiRpBiXkQQlLEAMMB8GA1UdIwQYMBaA
    \\FJOWliE/QNFcJ9c5vT0kAx8php9GMA0GCSqGSIb3DQEBBQUAA4IBAQA6tkm/xP9D
    \\MKoFhznkLGCDL0J0lj0SeSNuVVOa/nvdp8nsgnebVtf3viqFEXzUg7B9S2y/FKah
    \\mxh48GEyVWbKkOQc9YpF+xWlXHS7jw0vbi3Z3cKKeVXfi80tAAIiTE06mExUEQkX
    \\rLUb5FLh1ZiAqH9FCQO9lAgK0IDOyI28lO0oFG0BTKbcqGz8IDseA6iO/CENyvKp
    \\53fzw99QHRQ+425Cs4lugq4Ai5Sk0HE8J1ewkuOiVvCkIsAweI6393fEOQ4BmFke
    \\Cqnu3wPBG/qI0rgNgJgak0B+WnnJ1R3QGng5Cu++GsBcFxZTW8po5yiWgx/D7CTg
    \\xOT33y9coKTG
    \\-----END CERTIFICATE-----
;
pub const sha1_root_pem =
    \\-----BEGIN CERTIFICATE-----
    \\MIIC1TCCAb2gAwIBAgIBATANBgkqhkiG9w0BAQUFADATMREwDwYDVQQDDAhyc2Eu
    \\dGVzdDAgFw0yMDAxMDEwMDAwMDBaGA8yMDU2MDEwMTAwMDAwMFowEzERMA8GA1UE
    \\AwwIcnNhLnRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCLluUT
    \\pduczsUWqxEOHAufcwrxDexevRw3afmCGxJVQrbW039Jye7RjlX4Ex3SXQlv6Irt
    \\psd5bzdoA6zCFMotV2fLf38tkP/CDo+7uQzPCeVsi60a+MoDJDnhtIbw+WdL1gJ3
    \\Bu1ASK9NBYn2mtc2FX2GJPOpWwgzGdindm867UOfa8g1MTPwC1IRpjcqdydfbO+R
    \\zRMJYoCsQvw01MjwdoCUdB7sJGZ/mEfeONSc/yzzei1c1rXCoUKj05rtEHNfiV43
    \\KIZJoVz21fZQk8D3n/3/UOlMPHmp5e3lFnSwfsKaIKuYE6pBa031Y1k3N/UHAKJ7
    \\Fj3p9+4o4RKGWdl/AgMBAAGjMjAwMA8GA1UdEwEB/wQFMAMBAf8wHQYDVR0OBBYE
    \\FJOWliE/QNFcJ9c5vT0kAx8php9GMA0GCSqGSIb3DQEBBQUAA4IBAQBGNgW/w+Gk
    \\9+vpLGa2oRotpZA8g2LNY1E/v9+zUGMYrZMqSeBNi3ERxZCfEeOgzyNSBIj4wuKq
    \\wfHrdPGEZ8dg01QMIkvqLBOEZNIPNx1OEI/t9CtbL2MV/paGJ4uJR5OyPBxgHiia
    \\+7TbTZ7rylazk4b1Qz6EqdVdR5mQXSAAGPR/j2ba6mnH1aC0vKgKyyVJojGF5ahp
    \\XxmOnZcZCVkyO6kxclqSMG5HZF8R6/yiUQtrW0J2zF1yo9WmKlPfX+AxiAmNyu9D
    \\Lqt7/HaBm2UOVOuCXzOBBPdD4HyBmgDAccEFo06mOjVFnpCu4+RmN7WtJdmrSzKU
    \\EXEFrZV4YxN5
    \\-----END CERTIFICATE-----
;
pub const rsa1024_ca_pem =
    \\-----BEGIN CERTIFICATE-----
    \\MIIB2DCCAUGgAwIBAgIBATANBgkqhkiG9w0BAQsFADAXMRUwEwYDVQQDDAxyc2Ex
    \\MDI0LnRlc3QwIBcNMjAwMTAxMDAwMDAwWhgPMjA1NjAxMDEwMDAwMDBaMBcxFTAT
    \\BgNVBAMMDHJzYTEwMjQudGVzdDCBnzANBgkqhkiG9w0BAQEFAAOBjQAwgYkCgYEA
    \\thf/tvOne/1EOtakErm4gDS8nh+1IaJExofeprO5Op9RIyRsB5badLoUqV5a5jTx
    \\VxOkuzOVX9AwDgsRZRmoxB2crj23kgt88dCb3izfOkmZePjvWf8H7dmNmHf0ketm
    \\2FEcye87+eYj9vFpcKfhfnt8n/umTp0Kk7lUIS5KydcCAwEAAaMyMDAwDwYDVR0T
    \\AQH/BAUwAwEB/zAdBgNVHQ4EFgQUTO2gKpWLanhtQ/1hVbBO6a/1nDgwDQYJKoZI
    \\hvcNAQELBQADgYEAAxiUMqGD4xeGysWBMf+Ze30lt5z/IU0TIheG3GW7VZydi8eM
    \\zMMgS0088+VXNkpgiagbJMat0NIJqPY0yehCWZjkXM4ywCVwfcyt4wRfJaYCUSk7
    \\/MRhcGOHpAhI8YMSz9lzxdFy0kjc0WrQw43j3uCnPfn8tnYgZwbYkihUHd0=
    \\-----END CERTIFICATE-----
;
pub const rsa1024_leaf_pem =
    \\-----BEGIN CERTIFICATE-----
    \\MIIBmTCCAQKgAwIBAgIBATANBgkqhkiG9w0BAQsFADAXMRUwEwYDVQQDDAxyc2Ex
    \\MDI0LnRlc3QwIBcNMjAwMTAxMDAwMDAwWhgPMjA1NjAxMDEwMDAwMDBaMA8xDTAL
    \\BgNVBAMMBGxlYWYwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASmDHbvKd2JYoIF
    \\eXav2eag7RMw5uFy9M6tTI07Jd1k99aXDC81iPgiM0YVDFl+fr4c1dQSLrz3Vw42
    \\AFX/sbMto0IwQDAdBgNVHQ4EFgQU3nhIY0hwRHuIOJGkGJeRBCUsQAwwHwYDVR0j
    \\BBgwFoAUTO2gKpWLanhtQ/1hVbBO6a/1nDgwDQYJKoZIhvcNAQELBQADgYEAnvUI
    \\97yc+kobaMpTEroZ4eHKur6NNTv85698A07llvPVRM5iT0B2FqGbVDQ1hAnNrQJ/
    \\/gS73Bt5mnb6MvpSGsk+xGHJ2bv7CBAolkdrQmM6y0zrr5AbNydfX9q3BadrCVDL
    \\pBNXQBuezj7x4zIfYCmZzUbEYLqOaY8FWFkHPUM=
    \\-----END CERTIFICATE-----
;

/// Certificates no CA would issue, built where a test needs them. ECDSA P-256
/// with SHA-256, valid from 2020 to 2049 unless the Spec says otherwise.
pub const CertBuilder = struct {
    arena: std.mem.Allocator,

    const Ecdsa = std.crypto.sign.ecdsa.EcdsaP256Sha256;

    pub const Spec = struct {
        subject: []const u8,
        issuer: []const u8,
        /// Numbers for `keyPair`: whose key is certified, and whose signs.
        key: u8 = 0,
        signer: u8,
        /// A DER RSAPublicKey to certify in place of `key`'s; see `rsaKey`.
        rsa_key: ?[]const u8 = null,
        /// Made with `extension` and the helpers after it. Null: X.509 v1.
        extensions: ?[]const []const u8 = &.{},
        not_before: *const [13]u8 = "200101000000Z",
        not_after: *const [13]u8 = "491231235959Z",
    };

    pub fn keyPair(n: u8) Ecdsa.KeyPair {
        return Ecdsa.KeyPair.generateDeterministic(@splat(n)) catch unreachable;
    }

    pub fn certificate(b: CertBuilder, spec: Spec) []const u8 {
        const ecdsa_with_sha256 = b.tlv(0x30, &.{&.{ 0x06, 8, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 }});
        const p256 = b.tlv(0x30, &.{
            &.{ 0x06, 7, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01 },
            &.{ 0x06, 8, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 },
        });
        const rsa_encryption = b.tlv(0x30, &.{ &.{ 0x06, 9, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01 }, &.{ 0x05, 0 } });
        const tbs = b.tlv(0x30, &.{
            if (spec.extensions == null) "" else &.{ 0xa0, 3, 0x02, 1, 2 }, // v3
            &.{ 0x02, 1, 1 }, // serialNumber
            ecdsa_with_sha256,
            b.name(spec.issuer),
            b.tlv(0x30, &.{ b.tlv(0x17, &.{spec.not_before}), b.tlv(0x17, &.{spec.not_after}) }),
            b.name(spec.subject),
            if (spec.rsa_key) |key|
                b.tlv(0x30, &.{ rsa_encryption, b.tlv(0x03, &.{ &.{0}, key }) })
            else
                b.tlv(0x30, &.{ p256, b.tlv(0x03, &.{ &.{0}, &keyPair(spec.key).public_key.toUncompressedSec1() }) }),
            if (spec.extensions) |list| (if (list.len == 0) "" else b.tlv(0xa3, &.{b.tlv(0x30, list)})) else "",
        });
        var buf: [Ecdsa.Signature.der_encoded_length_max]u8 = undefined;
        const signature = (keyPair(spec.signer).sign(tbs, null) catch unreachable).toDer(&buf);
        return b.tlv(0x30, &.{ tbs, ecdsa_with_sha256, b.tlv(0x03, &.{ &.{0}, signature }) });
    }

    /// The DER of an embedded one.
    pub fn fromPem(b: CertBuilder, pem: []const u8) ![]const u8 {
        return tls13.parsePemCert(pem, try b.arena.alloc(u8, pem.len));
    }

    /// A DER RSAPublicKey of `bits` bits that nobody can sign with.
    pub fn rsaKey(b: CertBuilder, bits: u16) []const u8 {
        const n = b.arena.alloc(u8, (bits + 7) / 8) catch @panic("OOM");
        @memset(n, 0);
        n[0] = @as(u8, 1) << @intCast((bits - 1) % 8);
        n[n.len - 1] |= 1;
        return b.tlv(0x30, &.{ b.tlv(0x02, &.{ if (n[0] & 0x80 != 0) &.{0} else "", n }), &.{ 0x02, 3, 1, 0, 1 } });
    }

    /// `value` is the DER inside the OCTET STRING.
    pub fn extension(b: CertBuilder, oid: []const u8, critical: bool, value: []const u8) []const u8 {
        return b.tlv(0x30, &.{ b.tlv(0x06, &.{oid}), if (critical) &.{ 0x01, 1, 0xff } else "", b.tlv(0x04, &.{value}) });
    }

    /// Critical basicConstraints with CA:TRUE.
    pub fn isCa(b: CertBuilder) []const u8 {
        return b.extension(&.{ 0x55, 0x1D, 0x13 }, true, &.{ 0x30, 3, 0x01, 1, 0xff });
    }

    /// Critical keyUsage; digitalSignature is 0x80, keyCertSign 0x04.
    pub fn keyUsage(b: CertBuilder, bits: u8) []const u8 {
        return b.extension(&.{ 0x55, 0x1D, 0x0F }, true, &.{ 0x03, 2, @ctz(bits), bits });
    }

    /// extendedKeyUsage of id-kp.n: 1 is serverAuth, 2 clientAuth, 0 stands
    /// for anyExtendedKeyUsage.
    pub fn extendedKeyUsage(b: CertBuilder, critical: bool, purposes: []const u8) []const u8 {
        var oids: []const u8 = "";
        for (purposes) |n| {
            const oid: []const u8 = if (n == 0) &.{ 0x55, 0x1D, 0x25, 0 } else &.{ 0x2B, 6, 1, 5, 5, 7, 3, n };
            oids = std.mem.concat(b.arena, u8, &.{ oids, b.tlv(0x06, &.{oid}) }) catch @panic("OOM");
        }
        return b.extension(&.{ 0x55, 0x1D, 0x25 }, critical, b.tlv(0x30, &.{oids}));
    }

    pub fn dnsName(b: CertBuilder, name_: []const u8) []const u8 {
        return b.extension(&.{ 0x55, 0x1D, 0x11 }, false, b.tlv(0x30, &.{b.tlv(0x82, &.{name_})}));
    }

    /// An iPAddress entry: 4 bytes or 16.
    pub fn ipAddress(b: CertBuilder, bytes: []const u8) []const u8 {
        return b.extension(&.{ 0x55, 0x1D, 0x11 }, false, b.tlv(0x30, &.{b.tlv(0x87, &.{bytes})}));
    }

    /// Trusts `anchors`; freed with the arena.
    pub fn bundle(b: CertBuilder, anchors: []const []const u8) !std.crypto.Certificate.Bundle {
        var out: std.crypto.Certificate.Bundle = .empty;
        for (anchors) |der| {
            const start: u32 = @intCast(out.bytes.items.len);
            try out.bytes.appendSlice(b.arena, der);
            try out.parseCert(b.arena, start, @import("../sys.zig").realtimeSeconds());
        }
        return out;
    }

    pub fn tlv(b: CertBuilder, tag: u8, parts: []const []const u8) []const u8 {
        const value = std.mem.concat(b.arena, u8, parts) catch @panic("OOM");
        const len: u16 = @intCast(value.len);
        const header: []const u8 = if (len < 0x80)
            &.{ tag, @intCast(len) }
        else
            &.{ tag, 0x82, @intCast(len >> 8), @truncate(len) };
        return std.mem.concat(b.arena, u8, &.{ header, value }) catch @panic("OOM");
    }

    fn name(b: CertBuilder, common_name: []const u8) []const u8 {
        const attribute = b.tlv(0x30, &.{ &.{ 0x06, 3, 0x55, 0x04, 0x03 }, b.tlv(0x0c, &.{common_name}) });
        return b.tlv(0x30, &.{b.tlv(0x31, &.{attribute})});
    }
};
