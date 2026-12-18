-- Compatibility for older two-file invocations. Grants are now atomic.
\if :{?gj_split_applied}
\else
  \ir runtime-grants.sql
\endif
