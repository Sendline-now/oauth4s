package oauth4s.jwt

object SignatureVectors:
  val Keys: String =
    List(
      """{"kty":"RSA","n":"nbuknGIbDsUfh7UCmal_lIOtRzSJjFb-Sc1f39JBc77VME7eD4hgyhEgSfj6R1wQYbbEo2HApnqgavnnKBjQc-zhq5GXApXJc4Mq4Tu02JjoBzDm""" +
        """lrSWZn-q_7aUYix7ixZfL5vyRJdx0cY_Ly9RPH0gQ2OUziPvUa3GP0dLnLOZpCx5TVOO2QIkSWJ0R-X-E9Y07XQQK-w0MZi8keiaSrjc5ZkTHHf8IITDPxgJF4wrh5upM7""" +
        """BCMrYhkuMPgADwyM1gGcuXUjHlFdgIygFwlsG8jBv5EyKyXdkv56t86p44DogSCfbgKkS2--wM8Gk52e9oyxjC61xahXI5Hi0zgw","e":"AQAB","kid":"rsa"}""",
      """{"kty":"EC","x":"DKWQjQtOezC0SWgvlJItr2vzBoDCDWCp18n5hnQGbD0","y":"8fjtorL-EK6bY13cR-Ni-Q3WuSbCpTPhZ64j8JELrIM","crv":"P-256","kid""" +
        """":"ec256"}""",
      """{"kty":"EC","x":"8OQvt33U8rXmRaUf28uNxRdYn-ZO51PRJ3zAlJOQWqqPZCWmxtsxOLzYM7w7TJuW","y":"TlYJrEqEtfL5ZRZiquHtovziZJ9Wn-Isf_cvMVQGUG""" +
        """4MzcmkLJnatEOa4zxtJxFD","crv":"P-384","kid":"ec384"}""",
      """{"kty":"EC","x":"AIvTS-UT74i0h7xtwSUjmApdwYFBqUd08ItBauNGxoijZlWTLEEpWejZfoF0ikH_joF76UbczfjXZo5J8Pbi8Q4r","y":"AI0ObTX3P7KZmBxwiD""" +
        """SbQyYkWK06KE_0QztPb4VTv6dzL5QsnecqM9HjhhtuEzGsQotg44vj4M5jZOgiHfqwuDvf","crv":"P-521","kid":"ec512"}""",
      """{"kty":"oct","k":"3g88NYiy8JPLJULqliLsFxe4Okvsc2V_jYYRCBeokU2md2Y9tTHCYufd_l5fcer973-32bSf7viOPU_V0x-1lw","kid":"hmac"}""",
    ).mkString("""{"keys":[""", ",", "]}")

  val Tokens: List[(JwsAlgorithm, String)] =
    List(
      JwsAlgorithm.RS256 -> (
        "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InJzYSJ9.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLmNvbSIsInN1YiI6InVzZXItMSIsImF1ZCI6I" +
          "mNsaWVudC0xIiwiZXhwIjoxNzY3MjI1OTAwfQ.JoIA-WUSG6OAoWygZYOFD7LskYNFRKk57ug_TiXMbIodhGnvmF-68z8Uoog5IkxrGVXEYuLeXYGy1OO2w_nP3dabIfVy" +
          "-_CTvKH1J8JzT4exWxcs0kjt8DSBAlbtwc3ypTeUV7W23OXoNJiDypi2rxuazAdhuMJW8hub2PUlx9OxQLIIstSzadZlR47Xjc3B3SEs_6JvXKOI9c0wpOXR8Fuku0-LmW" +
          "dYViwQcUF6q95PPe_6Rq-dPNoVNw_TOdI1CIgIDBTQHJsO2pyBsMAuVrlwkbMwpk050FL4Xx1QVMOsUX_mP4cQduEZ_yzHK6o2yYC1Y4WSyaTepTVtqpIBeA"
      ),
      JwsAlgorithm.RS384 -> (
        "eyJhbGciOiJSUzM4NCIsInR5cCI6IkpXVCIsImtpZCI6InJzYSJ9.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLmNvbSIsInN1YiI6InVzZXItMSIsImF1ZCI6I" +
          "mNsaWVudC0xIiwiZXhwIjoxNzY3MjI1OTAwfQ.IMfq85JTnmbb7nZVDzN6RfWvI-pbOAqRFAaThISd-izPh_My9JcghxaOsFFyxod-Bsivy46KeLcPnHWU9VIITnDKM6H_" +
          "T8ysDtR4uqqGrTBeuk5cerM8wi9FnI4KT7HwPvGfBJKV95EyeE9HsszJv3d6w6foGL3vKNaPZogO3mrB_DFTAGNGG_VThAAdtxf6LLvY3RZ9Fw_8r7NzuVAkjgTi-zRSTL" +
          "XlGoCD1zgxSrrdy8vfDgwWx3rEzJ_eX3SrBwaQTsrR67v8A0WSxckl84f1VRzMYci6x046huLMVRL6LKnBUzEYxGJXgWbs-RbXwFROMAYE4QCvvpop_CQbOg"
      ),
      JwsAlgorithm.RS512 -> (
        "eyJhbGciOiJSUzUxMiIsInR5cCI6IkpXVCIsImtpZCI6InJzYSJ9.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLmNvbSIsInN1YiI6InVzZXItMSIsImF1ZCI6I" +
          "mNsaWVudC0xIiwiZXhwIjoxNzY3MjI1OTAwfQ.P9cbd9wNHAMOJfzE5jvGKaGn5saxeQwFN_GUjHAX1-lVmy5phHHqxMhmvBasCt0xM6oIxeMXOuUZjYNB8MeOuOyfNGfj" +
          "AXPXjF1Qun3UJGyGsqZKZ_wcaQ4MRt9g0FG_CBW7aUOBWBHLEmGtzqGpMHvcNwqk_VKfv28LyeNFoIf_NMgHjOeq4GHbcKmU1xYuBhx3tvSHYVLmVUfgvHPVIYZsGfvjpt" +
          "_0V7v2kBDZPhzJojobHu4D89hN55oFsVOCow7oHcg3lZaPUr-78c4S5uOn9s7J0RZscsZxghJt1Q4cPjPGCmQ5TQPX-VPGbTk3X_nMTT3nly7LFTEEC0xn9g"
      ),
      JwsAlgorithm.PS256 -> (
        "eyJhbGciOiJQUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InJzYSJ9.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLmNvbSIsInN1YiI6InVzZXItMSIsImF1ZCI6I" +
          "mNsaWVudC0xIiwiZXhwIjoxNzY3MjI1OTAwfQ.aX3CDhkizFugqomurZxw0eVFi1sQvdc2Z6z7jdb934yz3lMsGOrdeO-cOxkWwneCVkySbqmPq82wafWrcU0LwcpUwnth" +
          "SBwtfjEQx2Tw_8Hl2_O-I1EYjvq51Ht8Tahxevxh-qk6LGypTNs2UHiKwd7CRSIq5cox5HelhU_iJG7xAZ86FzXf8Rxc6gKx1-G_8Mjta2rrx7qcL-8yD59STi1RkMZotW" +
          "V6haHoCIqZ0PJXaE3Hpp9LUk7kANCrnF9jVfaK06VxoFladxXwgvm1JzKrrJHh7Et4y-M87zKbYK0Vn2qCZs_zJu5qUiLMVX0nfm60055L7xKQ7Hix9u-yow"
      ),
      JwsAlgorithm.PS384 -> (
        "eyJhbGciOiJQUzM4NCIsInR5cCI6IkpXVCIsImtpZCI6InJzYSJ9.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLmNvbSIsInN1YiI6InVzZXItMSIsImF1ZCI6I" +
          "mNsaWVudC0xIiwiZXhwIjoxNzY3MjI1OTAwfQ.cNgBtqVbV0QuwOn3gWtHF24Ck4Xqe_FKcCNXP7MhKE-Fd-P_UE50nrhL2D1I5z-rtBkG-UzchplyoDhZ5nz-MnBTg5Ul" +
          "P3mo5jX2bjtatVc7JlhiMfkdMhYFm9iPIcAj4MXkXd5QDClwrU6RTsd_JZ_honloTFjighbg7Vf5beWL_LzU6Ab-ML6LfHTGBECvIyA7Bg2WYDWIJpVfgJXieNuUZEQ1J-" +
          "9rZ0MrZtBcIUDEaD49PfFcEIkuCPtOo6BjMDAwIbtcXQeW51xeiKgxl6a1aPIA_ug07LS1OahYVMeUqqMYYZ3689nn2lnAVyKaz8vv90w-ktQcL1EAJt_ZWg"
      ),
      JwsAlgorithm.PS512 -> (
        "eyJhbGciOiJQUzUxMiIsInR5cCI6IkpXVCIsImtpZCI6InJzYSJ9.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLmNvbSIsInN1YiI6InVzZXItMSIsImF1ZCI6I" +
          "mNsaWVudC0xIiwiZXhwIjoxNzY3MjI1OTAwfQ.Wp5Gm97e-6XyB8PY5PiF0DLojWvKKOBRGgksgRNfBbH_WHyoc7zW8KZjVQ9mCkW3J4PYhTD8zuZxPScnacr8la3DvP-5" +
          "WBeSUqGy5QyjyUDrwPov6wNDIfNM_zMNB7hgYEon7EGEbY41xFJKL3kR-2NYy_UDiuAclIdA42VrkZR_Qka_bnnFupc0_3L2crvLDXFA7_UKCbS56hPNiMzMajZB-Bd4Dg" +
          "KicBTavuyHiYfUck0GBHKiU7x79QdakzexAHJ7vJcE5JbXY6AyhOgnAzNXtDkA8zvr5c_lbypwaFi8JL_bzY6bOIxbjO2oTGCdjUVY68gxx87GvXaUNzB4OQ"
      ),
      JwsAlgorithm.ES256 -> (
        "eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImVjMjU2In0.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLmNvbSIsInN1YiI6InVzZXItMSIsImF1ZC" +
          "I6ImNsaWVudC0xIiwiZXhwIjoxNzY3MjI1OTAwfQ.H8bszVLXFoDJIcXaSQRnwukczW4BboFlNoywRtUkEvH22whJkDx-o8yKL6gHLhlU7x2OrKZr2qPkYvDH0SEx2Q"
      ),
      JwsAlgorithm.ES384 -> (
        "eyJhbGciOiJFUzM4NCIsInR5cCI6IkpXVCIsImtpZCI6ImVjMzg0In0.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLmNvbSIsInN1YiI6InVzZXItMSIsImF1ZC" +
          "I6ImNsaWVudC0xIiwiZXhwIjoxNzY3MjI1OTAwfQ.lhXT8JhS1HoZWkRtUvgk85ukKeunj-Cdu7VPDPo-QCZs2fUrH5plbCFXoijKl6KviboA_sLeuQ9CjxdAyHJnktaFO" +
          "ASc4TWwKqcyz81WXB0K9E5WK_FTjAZLpVIlF7kF"
      ),
      JwsAlgorithm.ES512 -> (
        "eyJhbGciOiJFUzUxMiIsInR5cCI6IkpXVCIsImtpZCI6ImVjNTEyIn0.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLmNvbSIsInN1YiI6InVzZXItMSIsImF1ZC" +
          "I6ImNsaWVudC0xIiwiZXhwIjoxNzY3MjI1OTAwfQ.ATC2K3mZUBAYotPLpfKh9ZkbhNsoFM_UbR4ko1D_0Hy_OJZ84Ojs1etstlLlOyuLK2jvyXbVV6j4zq7MPxwdJRjQA" +
          "Z_E2hSQZdVomXs0v0QjDI-9gM8lPvhOn1DpHiCxz6Xob6kDAu3tfW-VJxbnI0cEKcWko9Ip6OD749g3hix9fxTu"
      ),
      JwsAlgorithm.HS256 -> (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImhtYWMifQ.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLmNvbSIsInN1YiI6InVzZXItMSIsImF1ZCI" +
          "6ImNsaWVudC0xIiwiZXhwIjoxNzY3MjI1OTAwfQ.0Iu1g8wqemJzMXv3wE6pFkr-U7zE3B0BM_wtHAjPaQM"
      ),
      JwsAlgorithm.HS384 -> (
        "eyJhbGciOiJIUzM4NCIsInR5cCI6IkpXVCIsImtpZCI6ImhtYWMifQ.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLmNvbSIsInN1YiI6InVzZXItMSIsImF1ZCI" +
          "6ImNsaWVudC0xIiwiZXhwIjoxNzY3MjI1OTAwfQ.VqF4w5EvJbNGgBol4iaKhRDLO-6XyDXRcP7B65dmPlLcUmpuE3GDvDfFj_Vafaci"
      ),
      JwsAlgorithm.HS512 -> (
        "eyJhbGciOiJIUzUxMiIsInR5cCI6IkpXVCIsImtpZCI6ImhtYWMifQ.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLmNvbSIsInN1YiI6InVzZXItMSIsImF1ZCI" +
          "6ImNsaWVudC0xIiwiZXhwIjoxNzY3MjI1OTAwfQ.0YqBsTGoww3zL-nYkmf9U59KSzdREaDJIXhupVAcOX5IlTdEqIcPomMEDFp_VnsXDyCTcB20b1aArZ1ql7bT_A"
      ),
    )

  val WeakKey: String =
    """{"kty":"RSA","n":"tV4jUzxKpyrdqLeVzwYvf9zBQZtv3gu64TtFXcFeGFHHfF6pjjoO80edNPGcYrvRNMmBT0ntC3RGvL1HuGhkC7QPZYxZ8XwiIymIAv_DVkxJK62l""" +
      """vOOAFnsoyU9Jzz2n3VKgv2KrtONfj-lCc2lMzNSg-Oz25a3cAkdqzkgU8pE","e":"AQAB","kid":"weak"}"""

  val WeakToken: String =
    "eyJhbGciOiJSUzI1NiIsImtpZCI6IndlYWsifQ.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLmNvbSIsInN1YiI6InVzZXItMSIsImF1ZCI6ImNsaWVudC0xIiw" +
      "iZXhwIjoxNzY3MjI1OTAwfQ.UJ1_5fPrUiKS55VhYsXPoGeSXX6NpSkhmkPj2-Pe4ZdaRN4KsVcgw_OM4nCJf9ZjnnKy2eM3bNDKC3AaBFn5pRnHeyd0d4A6Vj4bQqt1SU" +
      "2RytRVAJGJQBhLp27OzSnmrGjPvz39WWsAMntmWlMfm30xn8RjiSyP1J_TASx4uZU"
