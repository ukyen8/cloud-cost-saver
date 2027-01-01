use crate::error_reporter::ErrorReporter;
use crate::parsers::cfn::{value_as_u64, AWSResourceType, CloudFormation};
use crate::parsers::LineMarker;
use crate::rules::report_violation;
use crate::rules::violations::EbsViolation;

/// EBS-001: Flag legacy gp2 EBS volumes and block device mappings (20% cheaper gp3 drop-in).
pub fn check_ebs_gp2_volumes<L: LineMarker>(
    cloudformation: &CloudFormation,
    error_reporter: &mut ErrorReporter,
    line_marker: &L,
) {
    let Some(resources) = &cloudformation.resources else {
        return;
    };

    for (key, resource) in resources {
        let Some(props) = &resource.properties else {
            continue;
        };

        match &resource.type_ {
            AWSResourceType::EC2Volume => {
                let is_gp2 = match props.get("VolumeType") {
                    Some(vt) => vt.as_str().is_some_and(|s| s.eq_ignore_ascii_case("gp2")),
                    // Omitted VolumeType on AWS::EC2::Volume defaults to gp2 when Iops/SnapshotId are absent
                    None => !props.contains_key("Iops") && !props.contains_key("SnapshotId"),
                };

                if is_gp2 {
                    let size_gb = props.get("Size").and_then(value_as_u64);
                    let path: &[&str] = if props.contains_key("VolumeType") {
                        &[key, "Properties", "VolumeType"]
                    } else {
                        &[key]
                    };
                    report_violation(
                        cloudformation,
                        error_reporter,
                        line_marker,
                        Box::new(EbsViolation::Gp2Volume {
                            size_gb,
                            is_template: false,
                        }),
                        key,
                        path,
                    );
                }
            }
            AWSResourceType::EC2LaunchTemplate => {
                if let Some(mappings) = props
                    .get("LaunchTemplateData")
                    .and_then(|ltd| ltd.get("BlockDeviceMappings"))
                    .and_then(|b| b.as_sequence())
                {
                    for bdm in mappings {
                        if let Some(ebs) = bdm.get("Ebs") {
                            let is_gp2 = ebs
                                .get("VolumeType")
                                .and_then(|v| v.as_str())
                                .is_some_and(|s| s.eq_ignore_ascii_case("gp2"));
                            if is_gp2 {
                                let size_gb = ebs.get("VolumeSize").and_then(value_as_u64);
                                report_violation(
                                    cloudformation,
                                    error_reporter,
                                    line_marker,
                                    Box::new(EbsViolation::Gp2Volume {
                                        size_gb,
                                        is_template: true,
                                    }),
                                    key,
                                    &[key, "Properties", "LaunchTemplateData"],
                                );
                            }
                        }
                    }
                }
            }
            AWSResourceType::EC2Instance | AWSResourceType::AutoScalingLaunchConfiguration => {
                let is_template = matches!(
                    resource.type_,
                    AWSResourceType::AutoScalingLaunchConfiguration
                );
                if let Some(mappings) = props
                    .get("BlockDeviceMappings")
                    .and_then(|b| b.as_sequence())
                {
                    for bdm in mappings {
                        if let Some(ebs) = bdm.get("Ebs") {
                            let is_gp2 = ebs
                                .get("VolumeType")
                                .and_then(|v| v.as_str())
                                .is_some_and(|s| s.eq_ignore_ascii_case("gp2"));
                            if is_gp2 {
                                let size_gb = ebs.get("VolumeSize").and_then(value_as_u64);
                                report_violation(
                                    cloudformation,
                                    error_reporter,
                                    line_marker,
                                    Box::new(EbsViolation::Gp2Volume {
                                        size_gb,
                                        is_template,
                                    }),
                                    key,
                                    &[key, "Properties", "BlockDeviceMappings"],
                                );
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::cfn::parse_cloudformation_str;
    use crate::parsers::YamlLineMarker;
    use rstest::rstest;

    #[rstest]
    #[case(
        // 500 GB gp2 volume -> $10.00/mo fixed savings
        r#"
Resources:
  DataVol:
    Type: AWS::EC2::Volume
    Properties:
      AvailabilityZone: us-east-1a
      Size: 500
      VolumeType: gp2
"#,
        1,
        10.00
    )]
    #[case(
        // gp3 volume -> compliant
        r#"
Resources:
  DataVol:
    Type: AWS::EC2::Volume
    Properties:
      AvailabilityZone: us-east-1a
      Size: 500
      VolumeType: gp3
"#,
        0,
        0.0
    )]
    #[case(
        // LaunchTemplate with gp2 block device -> flagged
        r#"
Resources:
  WorkerLt:
    Type: AWS::EC2::LaunchTemplate
    Properties:
      LaunchTemplateData:
        BlockDeviceMappings:
          - DeviceName: /dev/xvda
            Ebs:
              VolumeSize: 50
              VolumeType: gp2
"#,
        1,
        0.0
    )]
    fn test_ebs_001_gp2(
        #[case] yaml: &str,
        #[case] expected_count: usize,
        #[case] expected_fixed_usd: f64,
    ) {
        let mut cfn = parse_cloudformation_str(yaml, "template.yaml").unwrap();
        cfn.resolve_parameters(None, "default");
        let lm = YamlLineMarker::from_source(yaml, false);
        let mut reporter = ErrorReporter::new("template.yaml");

        check_ebs_gp2_volumes(&cfn, &mut reporter, &lm);
        assert_eq!(reporter.len(), expected_count);
        assert!((reporter.total_fixed_savings_usd() - expected_fixed_usd).abs() < 0.01);
    }
}
