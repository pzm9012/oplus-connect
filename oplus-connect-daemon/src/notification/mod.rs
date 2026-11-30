//! ColorOS 15 notification sync over the systemui ICDF gRPC service.
//!
//! ColorOS 16/17 push notifications through the `Oplus_HeySynergy_…SyncNotification`
//! DataBus topics. ColorOS 15 (Reno10 Pro, PHV110) has no such topic: its
//! SystemUI exposes `icdf.IcdfNotificationManager` as an ICDF `ServiceJobProvider`
//! and streams `IcdfNotification` protobufs to every PC that calls
//! `icdfAddNotification`. [`oaf`] runs that subscription over the authenticated
//! panta session and [`proto`] decodes the generated-message fields.

pub mod bridge;
pub mod oaf;
pub mod proto;
