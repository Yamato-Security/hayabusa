# 対応しているフィールド修飾子

SigmaルールとHayabusaルールで各フィールド修飾子や相関ルールが何回使われているかをまとめています。

## Hayabusaが対応しているフィールド修飾子
| フィールド修飾子 | Sigmaルールでの使用回数 | Hayabusaルールでの使用回数 |
|:------------------------------|--------------:|-----------------:|
| all                           |            13 |                0 |
| base64offsetǀcontains         |             7 |                0 |
| base64ǀcontains               |             1 |                0 |
| cased                         |             0 |                0 |
| cidr                          |            36 |                0 |
| contains                      |          3133 |               23 |
| containsǀall                  |          1092 |                8 |
| containsǀcased                |             0 |                0 |
| containsǀexpand               |             3 |                0 |
| containsǀwindash              |           113 |                0 |
| endswith                      |          3340 |              283 |
| endswithfield                 |             0 |                0 |
| endswithǀcased                |             0 |                0 |
| endswithǀwindash              |             2 |                0 |
| equalsfield                   |             0 |                0 |
| exists                        |             0 |                0 |
| expand                        |            20 |                0 |
| fieldref                      |             4 |                1 |
| fieldrefǀcontains             |             0 |                0 |
| fieldrefǀendswith             |             0 |                2 |
| fieldrefǀstartswith           |             0 |                0 |
| gt                            |             0 |                0 |
| gte                           |             0 |                0 |
| lt                            |             0 |                0 |
| lte                           |             0 |                0 |
| re                            |           174 |               16 |
| reǀi                          |            20 |                0 |
| reǀm                          |             0 |                0 |
| reǀs                          |             0 |                0 |
| startswith                    |           574 |               11 |
| startswithǀcased              |             0 |                0 |
| utf16beǀbase64offsetǀcontains |             0 |                0 |
| utf16leǀbase64offsetǀcontains |             0 |                0 |
| utf16ǀbase64offsetǀcontains   |             0 |                0 |
| wideǀbase64offsetǀcontains    |             2 |                0 |

## Hayabusaが対応していないフィールド修飾子
今回の集計では該当するものはありません。

## Hayabusaが対応している相関ルール
| 相関ルール | Sigmaルールでの使用回数 | Hayabusaルールでの使用回数 |
|:---------------------------------|--------------:|-----------------:|
| event_count                      |             0 |                0 |
| event_count (with group-by)      |             0 |                1 |
| temporal                         |             0 |                0 |
| temporal (with group-by)         |             0 |                0 |
| temporal_ordered                 |             0 |                0 |
| temporal_ordered (with group-by) |             0 |                0 |
| value_count                      |             0 |                0 |
| value_count (with group-by)      |             0 |                2 |

## Hayabusaが対応していない相関ルール
今回の集計では該当するものはありません。

この表は最新のルールに基づいて毎月自動更新されます。

最終更新日： 2027/01/01
