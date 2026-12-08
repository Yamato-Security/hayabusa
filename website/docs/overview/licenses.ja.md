# ライセンス

Hayabusa とその検知ルールは、それぞれ異なるライセンスで公開されています。

## Hayabusa（ツール本体）

Hayabusa は **[Reciprocal Public License 1.5 (RPL-1.5)](https://opensource.org/license/RPL-1.5)** の下で公開されています。
完全な法的条文は、レポジトリの [`LICENSE.txt`](https://github.com/Yamato-Security/hayabusa/blob/main/LICENSE.txt) ファイルをご覧ください。

## 検知ルール

[Sigma](https://github.com/SigmaHQ/sigma) ルール、および Hayabusa の検知ルール
（[hayabusa-rules](https://github.com/Yamato-Security/hayabusa-rules) レポジトリで管理）は、
**[Detection Rule License（DRL）1.1](https://github.com/Yamato-Security/hayabusa-rules/blob/main/LICENSE.md)** の下で公開されています。

## 改変版を利用する場合

RPL は商用利用を認めています。改変版を業務で社内利用する場合を含め、改変版を「Deploy」すると、第 6 条に従い、拡張部分のソースコードを公開する義務が生じます。第 1.2 条では、内部での研究と個人的な利用は「Deploy」の定義から除かれています。

改良を行った際は、ぜひ [プルリクエストを送信](https://github.com/Yamato-Security/hayabusa/pulls) して
アップストリームのレポジトリに **還元** していただけると大変ありがたく思います。そうすることで、
コミュニティ全体があなたの成果から恩恵を受けられます。

!!! note "その他のデータ"
    Hayabusa は [MaxMind](https://www.maxmind.com) が作成した GeoLite2 データも利用しています。
