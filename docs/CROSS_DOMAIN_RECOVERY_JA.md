# 二つの DeFMI L1 間の請求と返却

各 L1 は自分のエスクローを管理する。片側が注文を準備し、他方だけが決済待ちになって通信が途絶えた場合、準備中の側は返却開始時刻に元の所有者へ返却できる。決済待ちの側も、相手の確定返却を示す委員会の受領証を受け取った後、同じ指図に対応する返却を実行できる。

## 有効化

双方の検証ノードと確定受領証の署名者を更新し、各 L1 にローカルドメインと相手の委員会を登録する。各 L1 のガバナンスは `defmivm.issueCrossDomainEnableRecovery` を一度実行する。承認対象は `defmi::cross_domain::cross_domain_configuration_statement(b"require-peer-finality:v1", &local_domain.id())` と、その L1 の現時点の `expectedBeforeRoot`。承認の形式は通常の構成変更と同じ。

既存の確定ブロックを再生できるよう、従来の台帳ではガバナンス取引の受理時点で動作が切り替わる。有効化は一方向であり、進行中の決済にも適用される。両 L1 で当該取引の受理を確認してから新しい決済を準備する。`defmivm.crossDomainLeg` は、受理済みブロックの ID・時刻、`peerFinalityRequired`、受領済みの相手の確定結果を返す。

## 通常決済と片側返却

| 目的 | ローカル台帳で必要な操作 |
|---|---|
| エスクローへの移動 | 元の決済指図を使って双方で prepare する。相手の `prepared` 受領証を各 L1 にリレーし、両脚を `Armed` にする。 |
| 受取人への請求 | 相手が `Armed` または既に `Claimed` である受理済みブロックに対する `armed` 受領証を各 L1 にリレーする。元の release witness、承認、claim order で請求する。 |
| 片側だけが `Armed` | `Prepared` 側が `refundAfter` 以降に元の refund order を執行する。その `Refunded` を証明する `refunded` 受領証を `Armed` 側に渡し、こちらでも `refundAfter` 以降に元の refund order を執行する。 |

署名者は `fetch_accepted_leg` でソース側を照会し、事前登録された当該指図の `FinalityBinding` と照合する。`FinalitySigner::sign`、`aggregate_receipt`、`relay_receipt` を順に使う。新しい二つのイベントは `defmivm.issueCrossDomainObservePeer` に入り、リレー先と脚とイベントに束縛される。受領証だけでは資産は移らない。

有効化後は、その相手について受信側が登録した最新の委員会 epoch を使う。旧 epoch の受領証が遅れて届いた場合は、有効な鍵と新鮮な受理済み状態から再証明する。保管期限を過ぎた binding、失効した鍵、すでに期限切れの送金指図、途中で sequence が変わった口座は拒否される。両側が `Armed` のまま請求の条件を満たせない場合には、タイムアウトだけで返却する権限は生じない。

## 特定取引の確定時刻

受理済みの取引を `defmivm.txStatus` に `{"txID":"…","includeBlockDetails":true}` で問い合わせると、その取引を収録したブロックの `acceptedAt` と取引の `method` を取得できる。時刻は当該ブロックの Unix 秒。取引 ID、ブロック ID、高さを保存済み受領証と照合する。過去のブロックを取得できない検証ノードでは、この詳細照会はエラーとなる。
